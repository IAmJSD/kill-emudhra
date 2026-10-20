import { test } from "node:test";
import assert from "node:assert";
import { createRequire } from "node:module";
import { BLOCKED_SPKI_SHA256 } from "kill-emudhra";
import { checkServerIdentity } from "node:tls";

test("ESM and CJS entries share one instance", () => {
  assert.equal(BLOCKED_SPKI_SHA256.size, 8);
  assert.equal(createRequire(import.meta.url)("kill-emudhra").BLOCKED_SPKI_SHA256, BLOCKED_SPKI_SHA256);
  assert.ok(checkServerIdentity[Symbol.for("kill-emudhra")]);
});

test("ESM import blocks the bad host", async () => {
  await assert.rejects(fetch("https://dv-g3b-emudhra.we-have-a-problem.com/"), (e) => e.cause?.code === "ERR_EMUDHRA_DISTRUSTED");
});
