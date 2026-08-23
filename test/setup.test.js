import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const html = readFileSync(new URL("../public/setup/index.html", import.meta.url), "utf8");
const script = readFileSync(new URL("../public/setup/setup.js", import.meta.url), "utf8");
const headers = readFileSync(new URL("../public/_headers", import.meta.url), "utf8");

test("setup offers equal guided and manual stateless paths", () => {
  assert.match(html, /Guided setup/);
  assert.match(html, /Manual setup/);
  assert.match(html, /id="endpoint"/);
  assert.match(html, /Copy encrypted URL/);
  assert.match(html, /Copy YAML/);
  assert.match(html, /Download \.leveret\.yml/);
  assert.match(html, /github\.com\/leveret-dev\/proxy#manual-setup/);
  assert.doesNotMatch(html, /<form\b/i);
});

test("setup cannot submit or transmit entered endpoints", () => {
  assert.match(headers, /connect-src 'none'/);
  assert.match(headers, /form-action 'none'/);
  assert.match(headers, /frame-ancestors 'none'/);
  assert.doesNotMatch(script, /\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon/);
  assert.match(script, /history\.replaceState/);
  assert.match(script, /sealJson/);
});
