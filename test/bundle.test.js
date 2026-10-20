// Bundlers resolve literal requires, so these must not appear in the shipped files.
const { test } = require("node:test");
const assert = require("node:assert");
const { readFileSync } = require("node:fs");

test("no literal electron require for bundlers to resolve", () => {
  for (const f of ["index.js", "index.mjs"]) {
    assert.doesNotMatch(readFileSync(`${__dirname}/../dist/${f}`, "utf8"), /require\(["']electron["']\)/);
  }
});

test("ESM entry has no require, so ESM bundles need no require banner", () => {
  assert.doesNotMatch(readFileSync(`${__dirname}/../dist/index.mjs`, "utf8"), /\brequire\(/);
});
