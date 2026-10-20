# kill-emudhra

Importing this package distrusts the eight eMudhra intermediate CAs whose private keys were
compromised ([disclosure](https://emudhra.we-have-a-problem.com/)), until Node.js ships a fix
([nodejs/node#66871](https://github.com/nodejs/node/pull/66871)).

```ts
import "kill-emudhra"; // ESM, first line of your entrypoint (Electron: the main process)
require("kill-emudhra"); // or CJS
```

Both entries are real builds with no `require("electron")` for bundlers to trip on, so esbuild and
friends bundle it for plain Node as CJS or ESM without extra config. Mixing both in one app (or
bundling a second copy) still patches `tls` only once.

- **Node:** wraps `tls.checkServerIdentity` and `tls.connect`. That covers `https`, `http2`,
  `fetch`/undici and raw `tls`, including callers that pass their own `checkServerIdentity`.
  Blocked connections fail with `ERR_EMUDHRA_DISTRUSTED`.
- **Electron:** in the main process it also calls `setCertificateVerifyProc` on every session, so
  windows and `net` are covered. That replaces any verify proc your app sets before it, and a
  verify proc set after it replaces this one. If you already use one, check against the exported
  `BLOCKED_SPKI_SHA256` set instead. Better still, update to 44.9.1 / 43.8.1 / 42.11.16.

Certificates are matched on their public key hash (SPKI), so every cross-sign of these CAs is
caught, both under emSign roots and under AAA Certificate Services.

**Not covered:** connections opened before the import (including pooled keep-alive sockets),
`rejectUnauthorized: false`, and `new tls.TLSSocket()` used directly without `tls.connect`.

`npm test` runs against the disclosure's live demo host.
