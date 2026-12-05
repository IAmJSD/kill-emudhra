// Side-effect import: distrusts the eMudhra intermediates whose keys leaked
// (https://emudhra.we-have-a-problem.com/) in Node's TLS stack and, in the
// Electron main process, in Chromium's verifier too.
import { X509Certificate, createHash } from "node:crypto";
import { createRequire, syncBuiltinESMExports } from "node:module";
import tls, { type ConnectionOptions, type DetailedPeerCertificate } from "node:tls";

// The CJS and ESM builds are separate files, so whichever loads first patches and owns the set.
const MARK = Symbol.for("kill-emudhra");
const shared = globalThis as { [MARK]?: ReadonlySet<string> };
const firstLoad = !shared[MARK];

// SHA-256 of the SubjectPublicKeyInfo. Matching on the key catches every
// cross-sign or re-issue of these CAs, not just the certificates we know about.
export const BLOCKED_SPKI_SHA256: ReadonlySet<string> = (shared[MARK] ??= new Set([
  "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105", // EM DV TLS CA - G3B
  "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b", // EM OV TLS CA - G3B
  "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41", // EM EV TLS CA - G3B
  "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f", // EM DV TLS CA - G3C
  "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8", // EM OV TLS CA - G3C
  "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0", // EM EV TLS CA - G3C
  "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6", // EM OV CS CA - G3B
  "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30", // EM OV CS CA - G3C
]));

const isBlocked = (x: X509Certificate) =>
  BLOCKED_SPKI_SHA256.has(
    createHash("sha256").update(x.publicKey.export({ type: "spki", format: "der" })).digest("hex"),
  );

type Check = typeof tls.checkServerIdentity & { [MARK]?: true };

function guard(original: Check): Check {
  if (original[MARK]) return original;
  const wrapped: Check = (host, cert) => {
    const chain: X509Certificate[] = [];
    const seen = new Set<string>();
    for (let c = cert as DetailedPeerCertificate; c?.raw && !seen.has(c.fingerprint256); c = c.issuerCertificate) {
      seen.add(c.fingerprint256);
      chain.push(new X509Certificate(c.raw));
    }
    // All of these CAs are pathlen:0, so a bad chain has one directly above the leaf. Also
    // require the leaf to verify under the issuer Node shows us, so a decoy can't hide it.
    if ((chain.length > 1 && !chain[0].verify(chain[1].publicKey)) || chain.some(isBlocked)) {
      return Object.assign(new Error(`Certificate for ${host} chains to a compromised eMudhra intermediate`), {
        code: "ERR_EMUDHRA_DISTRUSTED",
      });
    }
    return original(host, cert);
  };
  wrapped[MARK] = true;
  return wrapped;
}

// The default is read from the module object on every tls.connect, which covers
// https, http2 and fetch. Callers passing their own checkServerIdentity are wrapped too.
if (firstLoad) {
  tls.checkServerIdentity = guard(tls.checkServerIdentity);
  const connect = tls.connect;
  (tls as { connect: unknown }).connect = function (this: unknown, ...args: unknown[]) {
    const i = args.findIndex((a) => typeof a === "object" && a !== null);
    const opts = args[i] as ConnectionOptions | undefined;
    if (typeof opts?.checkServerIdentity === "function") {
      args[i] = { ...opts, checkServerIdentity: guard(opts.checkServerIdentity) };
    }
    return (connect as Function).apply(this, args);
  };
  syncBuiltinESMExports();
}

// Electron's BrowserWindow / net.fetch go through Chromium, not Node's tls.
interface ElectronCert {
  data: string;
  issuerCert?: ElectronCert;
}
interface ElectronSession {
  setCertificateVerifyProc(
    proc: (req: { certificate: ElectronCert; validatedCertificate?: ElectronCert }, cb: (code: number) => void) => void,
  ): void;
}

const flatten = (c?: ElectronCert) => {
  const out: X509Certificate[] = [];
  for (; c && out.length < 16; c = c.issuerCert) out.push(new X509Certificate(c.data));
  return out;
};

if (firstLoad && process.versions.electron && (process as { type?: string }).type === "browser") {
  // Not a literal require, so bundlers targeting plain Node don't try to resolve "electron".
  // Electron resolves it from any path, and this works in both builds.
  const { app, session } = createRequire(process.execPath)("electron");
  const install = (s: ElectronSession) =>
    s.setCertificateVerifyProc((req, cb) => {
      // -2 = net::ERR_FAILED, -3 = use Chromium's own verdict.
      try {
        const certs = [...flatten(req.validatedCertificate), ...flatten(req.certificate)];
        cb(certs.some(isBlocked) ? -2 : -3);
      } catch {
        cb(-3);
      }
    });
  // `session-created` fires for the default session too, when something first uses it. Reading
  // `session.defaultSession` here would create it in every process, and Chromium warms a spare
  // renderer for it: a main process that exits soon after (a CLI on the Electron binary) leaves
  // that renderer starting up with no parent, and on macOS it prints "No rendezvous client,
  // terminating process (parent died?)" into the terminal. Loaded after ready, the default
  // session may already exist without having been seen, so it is installed on directly.
  app.on("session-created", install);
  if (app.isReady()) install(session.defaultSession);
}
