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
  assert.equal(publicEndpointProblem("https://10.0.0.1/hook"), "10.0.0.1 is not a public hostname or IPv4 address.");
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

test("tells the pull request once what its maintainers must fix, and never names the endpoint", async () => {
  const secret = "webhook secret";
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const encryption = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const signing = generateKeyPairSync("ed25519");
  const encryptionKid = KEYSET.encryption.find((key) => key.status === "current").kid;
  const signingKid = KEYSET.signing.find((key) => key.status === "current").kid;
  const env = {
    APP_ID: "123",
    APP_PRIVATE_KEY: privateKey.export({ type: "pkcs1", format: "pem" }),
    ENDPOINT_DECRYPTION_KEYS: JSON.stringify({ [encryptionKid]: encryption.privateKey.export({ format: "jwk" }) }),
    DELIVERY_SIGNING_KEYS: JSON.stringify({ [signingKid]: signing.privateKey.export({ format: "jwk" }) }),
    WEBHOOK_SECRET: secret,
  };
  const sealed = (endpoint) => sealJson({ endpoint }, encryption.publicKey.export({ format: "jwk" }), encryptionKid);
  const config = (text) => Response.json({ type: "file", encoding: "base64", content: btoa(text) });
  const runWith = async (environment, { action = "opened", configResponse, challenge = 204, delivery = 204, token = 200 }) => {
    const body = JSON.stringify({ action, pull_request: { number: 7 }, installation: { id: 42 }, repository: { full_name: "o/r", default_branch: "main" } });
    const comments = [];
    const originalFetch = globalThis.fetch;
    const originalError = console.error;
    console.error = () => {};
    globalThis.fetch = async (input, init = {}) => {
      const url = String(input);
      if (url.endsWith("/access_tokens")) return token === 200 ? Response.json({ token: "ghs_t" }) : new Response("{}", { status: token });
      if (url.includes("/contents/.leveret.yml")) return configResponse();
      if (url.endsWith("/issues/7/comments")) {
        comments.push(JSON.parse(init.body).body);
        return new Response("{}", { status: 201 });
      }
      if (url.includes("/.well-known/leveret")) return new Response(null, { status: challenge });
      return new Response(null, { status: delivery });
    };
    try {
      const response = await worker.fetch(new Request("https://proxy.example/hook", {
        method: "POST",
        headers: { "x-github-delivery": "d", "x-github-event": "pull_request", "x-hub-signature-256": await signature(secret, new TextEncoder().encode(body)) },
        body,
      }), environment);
      return { status: response.status, comments };
    } finally {
      globalThis.fetch = originalFetch;
      console.error = originalError;
    }
  };
  const run = (scenario) => runWith(env, scenario);
  const good = await sealed("https://box.example/hook");
  const cases = [
    [{ configResponse: () => new Response("{}", { status: 404 }) }, 502, /No `\.leveret\.yml` was found/],
    [{ configResponse: () => config("relay: [unclosed\n") }, 502, /is invalid or missing/],
    [{ configResponse: () => config("other: 1\n") }, 502, /is invalid or missing `relay\.endpoint_jwe`/],
    [{ configResponse: () => config(`relay:\n  endpoint_jwe: "${good.slice(0, -4)}AAAA"\n`) }, 502, /could not be decrypted/],
    [{ configResponse: async () => config(`relay:\n  endpoint_jwe: "${await sealed("https://127.0.0.1/hook")}"\n`) }, 422, /not a valid public HTTPS URL/],
    [{ configResponse: () => config(`relay:\n  endpoint_jwe: "${good}"\n`), challenge: 404 }, 502, /did not pass the proxy's readiness check/],
    [{ configResponse: () => config(`relay:\n  endpoint_jwe: "${good}"\n`), delivery: 401 }, 502, /rejected the webhook delivery/],
  ];
  for (const [scenario, status, text] of cases) {
    const result = await run(scenario);
    assert.equal(result.status, status, String(text));
    assert.equal(result.comments.length, 1, String(text));
    assert.match(result.comments[0], text);
    assert.match(result.comments[0], /^🐇 \*\*Leveret cannot review this pull request\*\*\n\n/);
    assert.ok(!result.comments[0].includes("box.example") && !result.comments[0].includes("127.0.0.1"));
  }
  // a decryption key the proxy cannot import is the operator's fault: no notice
  const publicOnly = { ...env, ENDPOINT_DECRYPTION_KEYS: JSON.stringify({ [encryptionKid]: encryption.publicKey.export({ format: "jwk" }) }) };
  const operator = await runWith(publicOnly, { configResponse: () => config(`relay:\n  endpoint_jwe: "${good}"\n`) });
  assert.deepEqual(operator, { status: 502, comments: [] });
  // later events stay silent, and so do the proxy's own failures
  const missing = () => new Response("{}", { status: 404 });
  assert.equal((await run({ action: "synchronize", configResponse: missing })).comments.length, 0);
  assert.equal((await run({ configResponse: missing, token: 401 })).comments.length, 0);
  assert.equal((await run({ configResponse: () => new Response("{}", { status: 500 }) })).comments.length, 0);
  assert.equal((await run({ configResponse: () => config(`relay:\n  endpoint_jwe: "${good}"\n`) })).status, 202);
  // `review.enabled: false` drops every delivery quietly, sealed endpoint or not
  const ignored = await run({ configResponse: () => config(`review:\n  enabled: false\nrelay:\n  endpoint_jwe: "${good}"\n`), challenge: 500 });
  assert.deepEqual(ignored, { status: 202, comments: [] });
  assert.equal((await run({ configResponse: () => config("review:\n  enabled: false\n") })).comments.length, 0);
});

test("asks for issues: write only for the review command's issue_comment deliveries, and never posts a notice on one", async () => {
  const secret = "webhook secret";
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const env = { APP_ID: "123", APP_PRIVATE_KEY: privateKey.export({ type: "pkcs1", format: "pem" }), WEBHOOK_SECRET: secret };
  const send = async (event, payload) => {
    const body = JSON.stringify({ ...payload, installation: { id: 42 }, repository: { full_name: "o/r", default_branch: "main" } });
    const seen = { permissions: undefined, comments: 0 };
    const originalFetch = globalThis.fetch;
    const originalError = console.error;
    console.error = () => {};
    globalThis.fetch = async (input, init = {}) => {
      const url = String(input);
      if (url.endsWith("/access_tokens")) {
        seen.permissions = JSON.parse(init.body).permissions;
        return Response.json({ token: "ghs_t" });
      }
      if (url.endsWith("/comments")) seen.comments++;
      // no .leveret.yml: the failure that would notice an opened pull request
      return new Response("{}", { status: 404 });
    };
    try {
      await worker.fetch(new Request("https://proxy.example/hook", {
        method: "POST",
        headers: { "x-github-delivery": "d", "x-github-event": event, "x-hub-signature-256": await signature(secret, new TextEncoder().encode(body)) },
        body,
      }), env);
      return seen;
    } finally {
      globalThis.fetch = originalFetch;
      console.error = originalError;
    }
  };
  assert.deepEqual(await send("pull_request", { action: "opened", pull_request: { number: 7 } }), {
    permissions: { contents: "read", pull_requests: "write" },
    comments: 1,
  });
  assert.deepEqual(await send("issue_comment", { action: "created", issue: { number: 7, pull_request: {} }, comment: { id: 1 } }), {
    permissions: { contents: "read", pull_requests: "write", issues: "write" },
    comments: 0,
  });
});
