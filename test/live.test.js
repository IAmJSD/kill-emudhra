// Hits the disclosure's demo host, whose leaf is signed by the leaked EM DV TLS CA - G3B key
// and is trusted by stock Node via the emSign ECC Root CA - G3 cross-sign.
const { test } = require("node:test");
const assert = require("node:assert");
const https = require("node:https");
const tls = require("node:tls");

const BAD = "dv-g3b-emudhra.we-have-a-problem.com";

const handshake = (opts = {}) =>
  new Promise((res) => {
    const s = tls.connect({ host: BAD, port: 443, servername: BAD, ...opts }, () => (s.end(), res(null)));
    s.on("error", res);
  });

// Baseline on a raw socket: a pooled fetch connection opened here would be reused later.
test("stock Node trusts the bad host, then fetch rejects it after import", async () => {
  assert.equal(await handshake(), null);
  require("..");
  await assert.rejects(fetch(`https://${BAD}/`), (e) => e.cause?.code === "ERR_EMUDHRA_DISTRUSTED");
});

test("https.get is blocked", async () => {
  require("..");
  const err = await new Promise((res) => https.get(`https://${BAD}/`, () => res(null)).on("error", res));
  assert.equal(err?.code, "ERR_EMUDHRA_DISTRUSTED");
});

test("a caller-supplied checkServerIdentity cannot bypass it", async () => {
  require("..");
  const err = await handshake({ checkServerIdentity: () => undefined });
  assert.equal(err?.code, "ERR_EMUDHRA_DISTRUSTED");
});

test("unaffected sites still work", async () => {
  require("..");
  assert.ok((await fetch("https://example.com/")).ok);
});
