import assert from "node:assert/strict";
import { generateKeyPairSync, verify as verifyRsa } from "node:crypto";
import test from "node:test";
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
      "x-github-event": "pull_request",
      "x-hub-signature-256": `sha256=${"0".repeat(64)}`,
    },
    body: "too large",
  }), { WEBHOOK_SECRET: "unused" });
  assert.equal(response.status, 413);
});

test("relays one signed delivery end to end", async () => {
  const secret = "webhook secret";
  const body = JSON.stringify({
    installation: { id: 42 },
    repository: { full_name: "leveret-dev/leveret", default_branch: "main" },
  });
  const bytes = new TextEncoder().encode(body);
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (input, init = {}) => {
    const url = String(input);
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
      return Response.json({ type: "file", encoding: "base64", content: btoa("endpoint: https://box.example/hook\n") });
    }
    if (url.includes("/.well-known/leveret")) {
      assert.match(url, /repo=leveret-dev%2Fleveret/);
      assert.match(url, /iid=42/);
      return new Response(null, { status: 204 });
    }
    assert.equal(url, "https://box.example/hook");
    assert.equal(init.headers.Authorization, "Bearer ghs_installation_token");
    assert.equal(new TextDecoder().decode(init.body), body);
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
      APP_PRIVATE_KEY: { get: async () => privateKey.export({ type: "pkcs1", format: "pem" }) },
      WEBHOOK_SECRET: secret,
    });
    assert.equal(response.status, 202);
    assert.equal(calls.length, 4);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
