import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, verify as verifyRsa } from "node:crypto";
import test from "node:test";
import { KEYSET } from "../public/setup/keys.js";
import { sealJson } from "../public/setup/sealed.js";
import { verifyDelivery } from "../src/delivery.js";
import worker, { publicEndpointProblem, verifySignature } from "../src/index.js";

async function signature(secret, body) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signed = new Uint8Array(await crypto.subtle.sign("HMAC", key, body));
  return `sha256=${[...signed].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

test("validates GitHub's published webhook vector", async () => {
  const body = new TextEncoder().encode("Hello, World!");
  assert.equal(await verifySignature("It's a Secret to Everybody", body, "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"), true);
  assert.equal(await verifySignature("wrong", body, "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"), false);
});

test("rejects private destinations", () => {
  for (const endpoint of ["http://box.example/hook", "https://box.example/hook?token=x", "https://127.0.0.1/hook", "https://10.0.0.1/hook", "https://169.254.169.254/hook", "https://[::1]/hook", "https://[::ffff:127.0.0.1]/hook", "https://box.local/hook"]) {
    assert.ok(publicEndpointProblem(endpoint), endpoint);
  }
  assert.equal(publicEndpointProblem("https://box.example/hook"), null);
});

test("rejects an oversized delivery before doing outbound work", async () => {
  const response = await worker.fetch(new Request("https://proxy.example/hook", {
    method: "POST",
    headers: {
      "content-length": String(25 * 1024 * 1024 + 1),
      "x-github-delivery": "delivery-oversized",
      "x-github-event": "pull_request",
      "x-hub-signature-256": `sha256=${"0".repeat(64)}`,
    },
    body: "too large",
  }), { WEBHOOK_SECRET: "unused" });
  assert.equal(response.status, 413);
});

test("publishes the versioned public keyset without mutable caching", async () => {
  const response = await worker.fetch(new Request("https://proxy.example/.well-known/leveret-keys.json"), {});
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), KEYSET);
  assert.equal(response.headers.get("cache-control"), "public, max-age=300");
  assert.match(response.headers.get("etag"), /^"[0-9a-f]{64}"$/);
});

test("relays one signed delivery end to end", async () => {
  const secret = "webhook secret";
  const body = JSON.stringify({
    installation: { id: 42 },
    repository: { full_name: "leveret-dev/leveret", default_branch: "main" },
  });
  const bytes = new TextEncoder().encode(body);
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const encryption = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const signing = generateKeyPairSync("ed25519");
  const encryptionKid = KEYSET.encryption.find((key) => key.status === "current").kid;
  const signingKid = KEYSET.signing.find((key) => key.status === "current").kid;
  const endpointJwe = await sealJson(
    { endpoint: "https://box.example/hook" },
    encryption.publicKey.export({ format: "jwk" }),
    encryptionKid,
  );
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (input, init = {}) => {
    const url = String(input);
    // Workers' fetch throws a TypeError on `redirect: "error"`; only "follow" and "manual" exist there
    if (!["follow", "manual"].includes(init.redirect)) throw new TypeError(`redirect ${init.redirect} unsupported`);
    calls.push({ url, init });
    if (url.endsWith("/app/installations/42/access_tokens")) {
      assert.match(init.headers.Authorization, /^Bearer [^.]+\.[^.]+\.[^.]+$/);
      const jwt = init.headers.Authorization.slice("Bearer ".length);
      const [header, payload, signature] = jwt.split(".");
      assert.equal(JSON.parse(Buffer.from(payload, "base64url")).iss, "123");
      assert.equal(verifyRsa("RSA-SHA256", Buffer.from(`${header}.${payload}`), publicKey, Buffer.from(signature, "base64url")), true);
      return Response.json({ token: "ghs_installation_token" });
    }
    if (url.includes("/contents/.leveret.yml")) {
      assert.equal(init.headers.Authorization, "Bearer ghs_installation_token");
      return Response.json({
        type: "file",
        encoding: "base64",
        content: btoa(`relay:\n  endpoint_jwe: "${endpointJwe}"\n`),
      });
    }
    if (url.includes("/.well-known/leveret")) {
      assert.match(url, /repo=leveret-dev%2Fleveret/);
      assert.match(url, /iid=42/);
      return new Response(null, { status: 204 });
    }
    assert.equal(url, "https://box.example/hook");
    assert.equal(init.headers.Authorization, "Bearer ghs_installation_token");
    assert.equal(new TextDecoder().decode(init.body), body);
    assert.equal(init.headers["x-leveret-installation-id"], "42");
    assert.equal(init.headers["x-leveret-key-id"], signingKid);
    assert.match(init.headers["x-leveret-signature"], /^[A-Za-z0-9_-]+$/);
    assert.equal(await verifyDelivery({
      timestamp: Number(init.headers["x-leveret-timestamp"]),
      delivery: "delivery-1",
      repository: "leveret-dev/leveret",
      installationId: 42,
      event: "pull_request",
      bodyHash: createHash("sha256").update(body).digest("hex"),
      configHash: createHash("sha256").update(endpointJwe).digest("hex"),
    }, init.headers["x-leveret-signature"], signing.publicKey.export({ format: "jwk" })), true);
    return new Response(null, { status: 204 });
  };

  try {
    const response = await worker.fetch(new Request("https://proxy.example/hook", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-delivery": "delivery-1",
        "x-github-event": "pull_request",
        "x-hub-signature-256": await signature(secret, bytes),
      },
      body,
    }), {
      APP_ID: "123",
      APP_PRIVATE_KEY: privateKey.export({ type: "pkcs1", format: "pem" }),
      ENDPOINT_DECRYPTION_KEYS: JSON.stringify({
        [encryptionKid]: encryption.privateKey.export({ format: "jwk" }),
      }),
      DELIVERY_SIGNING_KEYS: JSON.stringify({
        [signingKid]: signing.privateKey.export({ format: "jwk" }),
      }),
      WEBHOOK_SECRET: secret,
    });
    assert.equal(response.status, 202);
    assert.equal(calls.length, 4);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("names the failing step in the 502, and logs no secret", async () => {
  const secret = "webhook secret";
  const body = JSON.stringify({ installation: { id: 42 }, repository: { full_name: "leveret-dev/leveret", default_branch: "main" } });
  const request = async () => new Request("https://proxy.example/hook", {
    method: "POST",
    headers: { "x-github-delivery": "d", "x-github-event": "pull_request", "x-hub-signature-256": await signature(secret, new TextEncoder().encode(body)) },
    body,
  });
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const env = { APP_ID: "123", APP_PRIVATE_KEY: privateKey.export({ type: "pkcs1", format: "pem" }), WEBHOOK_SECRET: secret };
  const originalFetch = globalThis.fetch;
  const originalError = console.error;
  const logged = [];
  console.error = (line) => logged.push(line);
  try {
    const broken = await worker.fetch(await request(), { ...env, APP_PRIVATE_KEY: "-----BEGIN RSA PRIVATE KEY-----\\nnot base64!\\n-----END RSA PRIVATE KEY-----" });
    assert.equal(broken.status, 502);
    assert.equal(await broken.text(), "relay unavailable: app-jwt");
    globalThis.fetch = async () => new Response("{}", { status: 401 });
    const refused = await worker.fetch(await request(), env);
    assert.equal(await refused.text(), "relay unavailable: installation-token");
    assert.deepEqual(JSON.parse(logged.at(-1)), { msg: "relay failed", step: "installation-token", delivery: "d", repository: "leveret-dev/leveret", error: "Error", status: "401" });
    assert.ok(logged.every((line) => !line.includes("PRIVATE KEY") && !line.includes(secret)));
  } finally {
    globalThis.fetch = originalFetch;
    console.error = originalError;
  }
});
