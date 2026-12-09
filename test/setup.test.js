import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const html = readFileSync(new URL("../public/setup/index.html", import.meta.url), "utf8");
const script = readFileSync(new URL("../public/setup/setup.js", import.meta.url), "utf8");
const headers = readFileSync(new URL("../public/_headers", import.meta.url), "utf8");
const manual = readFileSync(new URL("../docs/manual-setup.md", import.meta.url), "utf8");

test("setup offers equal browser and local stateless paths", () => {
  assert.match(html, /Guided setup/);
  assert.match(html, /Local command/);
  assert.match(html, /No proxy deployment required/);
  assert.match(html, /id="endpoint"/);
  assert.match(html, /Copy encrypted value/);
  assert.match(html, /Copy YAML/);
  assert.match(html, /Download \.leveret\.yml/);
  assert.match(html, /github\.com\/leveret-dev\/proxy\/blob\/main\/docs\/manual-setup\.md/);
  assert.doesNotMatch(html, /<form\b/i);
});

test("manual guide covers hosted endpoint encryption only", () => {
  assert.match(manual, /does not deploy or configure a proxy/i);
  assert.match(manual, /endpoint_jwe/);
  assert.doesNotMatch(manual, /wrangler|APP_PRIVATE_KEY|ENDPOINT_DECRYPTION_KEYS/);
});

test("setup cannot submit or transmit entered endpoints", () => {
  assert.match(headers, /connect-src 'none'/);
  assert.match(headers, /form-action 'none'/);
  assert.match(headers, /frame-ancestors 'none'/);
  assert.doesNotMatch(script, /\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon/);
  assert.match(script, /history\.replaceState/);
  assert.match(script, /sealJson/);
});
