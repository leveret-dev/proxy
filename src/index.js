import { parse } from "yaml";
import { publicEndpointProblem } from "../public/setup/endpoint.js";
import { KEYSET } from "../public/setup/keys.js";
import { openJson } from "../public/setup/sealed.js";
import { signDelivery } from "./delivery.js";

export { publicEndpointProblem } from "../public/setup/endpoint.js";

const MAX_BODY_BYTES = 25 * 1024 * 1024;
const GITHUB_API = "https://api.github.com";
const GITHUB_HEADERS = {
  Accept: "application/vnd.github+json",
  "User-Agent": "leveret-proxy",
  "X-GitHub-Api-Version": "2026-03-10",
};
const encoder = new TextEncoder();
const decoder = new TextDecoder();
let cachedKey;
let cachedPem;
let cachedJwt;

function json(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

async function publicKeys() {
  const body = JSON.stringify(KEYSET);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(body)));
  const etag = [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return new Response(body, {
    headers: {
      "content-type": "application/json",
      "cache-control": "public, max-age=300",
      etag: `"${etag}"`,
    },
  });
}

function concat(...parts) {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function derLength(length) {
  if (length < 128) return Uint8Array.of(length);
  const bytes = [];
  while (length) {
    bytes.unshift(length & 255);
    length >>>= 8;
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

function der(tag, content) {
  return concat(Uint8Array.of(tag), derLength(content.length), content);
}

function pemBytes(pem) {
  return Uint8Array.from(
    atob(pem.replace(/-----[^-]+-----|\s/g, "")),
    (character) => character.charCodeAt(0),
  );
}

function privateKeyBytes(pem) {
  const bytes = pemBytes(pem);
  if (!pem.includes("BEGIN RSA PRIVATE KEY")) return bytes;
  const rsaAlgorithm = Uint8Array.from([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
  ]);
  return der(0x30, concat(der(0x02, Uint8Array.of(0)), rsaAlgorithm, der(0x04, bytes)));
}

function base64url(value) {
  const bytes = typeof value === "string" ? encoder.encode(value) : value;
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

async function signingKey(pem) {
  if (pem !== cachedPem) {
    cachedPem = pem;
    cachedKey = crypto.subtle.importKey(
      "pkcs8",
      privateKeyBytes(pem),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"],
    );
  }
  return cachedKey;
}

async function appJwt(appId, pem) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedJwt?.appId === appId && cachedJwt.pem === pem && cachedJwt.expires > now + 60) {
    return cachedJwt.value;
  }
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const expires = now + 9 * 60;
  const payload = base64url(JSON.stringify({ iat: now - 60, exp: expires, iss: appId }));
  const unsigned = `${header}.${payload}`;
  const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", await signingKey(pem), encoder.encode(unsigned)));
  const value = `${unsigned}.${base64url(signature)}`;
  cachedJwt = { appId, pem, expires, value };
  return value;
}

async function installationToken(jwt, installationId, repository, event) {
  const response = await fetch(`${GITHUB_API}/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    redirect: "manual",
    headers: { ...GITHUB_HEADERS, Authorization: `Bearer ${jwt}`, "content-type": "application/json" },
    body: JSON.stringify({
      repositories: [repository.split("/")[1]],
      // the review command reacts to its comment (Issues: write); only installations that granted Issues get issue_comment deliveries
      permissions: { contents: "read", pull_requests: "write", ...(event === "issue_comment" ? { issues: "write" } : {}) },
    }),
  });
  if (!response.ok) throw new Error(`installation token request failed with HTTP ${response.status}`);
  const result = await response.json();
  if (typeof result.token !== "string") throw new Error("installation token missing");
  return result.token;
}

async function repositoryEndpoint(repository, branch, token) {
  const response = await fetch(
    `${GITHUB_API}/repos/${repository}/contents/.leveret.yml?ref=${encodeURIComponent(branch)}`,
    { redirect: "manual", headers: { ...GITHUB_HEADERS, Authorization: `Bearer ${token}` } },
  );
  if (response.status === 404) throw Object.assign(new Error("repository configuration missing: HTTP 404"), { notice: "config-missing" });
  if (!response.ok) throw new Error(`repository configuration unavailable: HTTP ${response.status}`);
  const result = await response.json();
  if (result.type !== "file" || result.encoding !== "base64" || typeof result.content !== "string") {
    throw new Error("repository configuration invalid");
  }
  let config;
  try {
    config = parse(decoder.decode(Uint8Array.from(atob(result.content.replace(/\s/g, "")), (character) => character.charCodeAt(0))));
  } catch (error) {
    throw Object.assign(error, { notice: "config-invalid" });
  }
  // a repository the App can reach but nobody wants reviewed opts out with Leveret's own `review.enabled: false`
  if (config?.review?.enabled === false) return null;
  if (!config || typeof config.relay?.endpoint_jwe !== "string") throw Object.assign(new Error("sealed repository endpoint missing"), { notice: "config-invalid" });
  return config.relay.endpoint_jwe;
}

async function sha256(value) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", typeof value === "string" ? encoder.encode(value) : value));
  return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function appendedUrl(endpoint, path, params) {
  const url = new URL(endpoint.endsWith("/") ? endpoint : `${endpoint}/`);
  url.pathname = `${url.pathname.replace(/\/$/, "")}${path}`;
  url.search = "";
  url.hash = "";
  for (const [name, value] of Object.entries(params)) url.searchParams.set(name, String(value));
  return url;
}

async function readCappedBody(request) {
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) return null;
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return concat(...chunks);
}

export async function verifySignature(secret, body, signature) {
  if (!/^sha256=[0-9a-f]{64}$/.test(signature ?? "")) return false;
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const received = Uint8Array.from(signature.slice(7).match(/../g), (byte) => Number.parseInt(byte, 16));
  return crypto.subtle.verify("HMAC", key, received, body);
}

// what the repository's maintainers can fix themselves; the proxy's own failures (its secrets, Cloudflare) are logged only
const SETUP_URL = "https://proxy.leveret-dev.io/setup";
const SETUP_LINK = `[proxy.leveret-dev.io/setup](${SETUP_URL})`;
const NOTICES = {
  "config-missing": `No \`.leveret.yml\` was found on the default branch. Generate one at ${SETUP_LINK} and commit it to the default branch.`,
  "config-invalid": `The \`.leveret.yml\` on the default branch is invalid or missing \`relay.endpoint_jwe\`. Generate a new file at ${SETUP_LINK}.`,
  "endpoint-decrypt": `The encrypted server URL in \`.leveret.yml\` could not be decrypted (it may be corrupted or encrypted with a retired key). Re-encrypt it at ${SETUP_LINK}.`,
  "endpoint-unsafe": `The encrypted server URL in \`.leveret.yml\` is not a valid public HTTPS URL, so the proxy refused to forward this event. Encrypt a public HTTPS URL at ${SETUP_LINK}.`,
  "endpoint-challenge": "The Leveret server did not pass the proxy's readiness check. It may be offline, the encrypted server URL may be wrong, or this repository may not be allowed in `LEVERET_SERVES`.",
  "endpoint-delivery": "The Leveret server rejected the webhook delivery. Verify that it trusts the proxy's published signing keys and that it allows this repository in `LEVERET_SERVES`.",
};

// one comment when a pull request opens, so an unconfigured or unreachable setup is not silent; never names the endpoint
async function postNotice(notice, payload, repository, token) {
  const number = payload.pull_request?.number;
  if (!NOTICES[notice] || !token || !Number.isSafeInteger(number) || !["opened", "reopened"].includes(payload.action)) return;
  try {
    await fetch(`${GITHUB_API}/repos/${repository}/issues/${number}/comments`, {
      method: "POST",
      redirect: "manual",
      headers: { ...GITHUB_HEADERS, Authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ body: `🐇 **Leveret cannot review this pull request**\n\n${NOTICES[notice]}\n\n<sub>Posted once when a pull request is opened or reopened.</sub>` }),
    });
  } catch {
    // best effort: the log line already records the failure
  }
}

async function relay(request, env) {
  const signature = request.headers.get("x-hub-signature-256");
  const event = request.headers.get("x-github-event");
  const delivery = request.headers.get("x-github-delivery");
  if (!signature) return new Response("missing signature", { status: 401 });
  if (!event) return new Response("missing event", { status: 400 });
  if (!delivery) return new Response("missing delivery", { status: 400 });
  const body = await readCappedBody(request);
  if (!body) return new Response("payload too large", { status: 413 });
  if (!(await verifySignature(env.WEBHOOK_SECRET, body, signature))) return new Response("invalid signature", { status: 401 });

  let payload;
  try {
    payload = JSON.parse(decoder.decode(body));
  } catch {
    return new Response("invalid JSON", { status: 400 });
  }
  const installationId = payload.installation?.id;
  const repository = payload.repository?.full_name;
  const branch = payload.repository?.default_branch;
  if (!Number.isSafeInteger(installationId) || typeof repository !== "string" || !/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i.test(repository) ||
    typeof branch !== "string" || !branch) {
    return new Response("incomplete webhook", { status: 422 });
  }

  // the step that failed goes into the 502 and the log, so an operator can tell a bad secret from an unreachable box;
  // only fixed step names and HTTP statuses, never a secret or a response body
  let step = "app-jwt";
  let token;
  let notice;
  try {
    const jwt = await appJwt(env.APP_ID, env.APP_PRIVATE_KEY);
    step = "installation-token";
    token = await installationToken(jwt, installationId, repository, event);
    step = "repository-config";
    const endpointJwe = await repositoryEndpoint(repository, branch, token);
    if (endpointJwe === null) return new Response("ignored", { status: 202 });
    step = "endpoint-decrypt";
    const decryptionKeys = JSON.parse(env.ENDPOINT_DECRYPTION_KEYS);
    // a key the proxy cannot import is the operator's to fix: fail before the notice, so no repository is told to reseal
    await Promise.all(Object.values(decryptionKeys).map((key) =>
      crypto.subtle.importKey("jwk", key, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"])));
    notice = "endpoint-decrypt";
    const decrypted = await openJson(endpointJwe, decryptionKeys);
    if (!decrypted || typeof decrypted.endpoint !== "string" || Object.keys(decrypted).some((key) => key !== "endpoint")) {
      throw new Error("sealed endpoint schema invalid");
    }
    const endpoint = decrypted.endpoint;
    if (publicEndpointProblem(endpoint)) {
      await postNotice("endpoint-unsafe", payload, repository, token);
      return new Response("unsafe endpoint", { status: 422 });
    }
    step = "endpoint-challenge";
    notice = "endpoint-challenge";
    const challenge = await fetch(appendedUrl(endpoint, "/.well-known/leveret", { repo: repository, iid: installationId }), {
      method: "GET",
      redirect: "manual",
    });
    if (!challenge.ok) throw new Error(`endpoint challenge failed with HTTP ${challenge.status}`);
    step = "delivery-signing";
    notice = undefined;
    const signingKey = KEYSET.signing.find((key) => key.status === "current");
    const privateSigningKey = signingKey && JSON.parse(env.DELIVERY_SIGNING_KEYS)[signingKey.kid];
    if (!signingKey || !privateSigningKey) throw new Error("delivery signing key unavailable");
    const timestamp = Math.floor(Date.now() / 1000);
    const configHash = await sha256(endpointJwe);
    const deliverySignature = await signDelivery({
      timestamp,
      delivery,
      repository,
      installationId,
      event,
      bodyHash: await sha256(body),
      configHash,
    }, privateSigningKey);
    step = "endpoint-delivery";
    notice = "endpoint-delivery";
    const forwarded = await fetch(endpoint, {
      method: "POST",
      redirect: "manual",
      headers: {
        Authorization: `Bearer ${token}`,
        "content-type": request.headers.get("content-type") ?? "application/json",
        "x-github-delivery": delivery,
        "x-github-event": event,
        "x-leveret-config-hash": configHash,
        "x-leveret-installation-id": String(installationId),
        "x-leveret-key-id": signingKey.kid,
        "x-leveret-repository": repository,
        "x-leveret-signature": deliverySignature,
        "x-leveret-timestamp": String(timestamp),
      },
      body,
    });
    if (!forwarded.ok) throw new Error(`endpoint delivery failed with HTTP ${forwarded.status}`);
    return new Response(null, { status: 202 });
  } catch (error) {
    console.error(JSON.stringify({ msg: "relay failed", step, delivery, repository, error: error instanceof Error ? error.name : "unknown", status: /HTTP (\d{3})/.exec(String(error?.message))?.[1] ?? null }));
    await postNotice(error?.notice ?? notice, payload, repository, token);
    return new Response(`relay unavailable: ${step}`, { status: 502 });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/version") {
      return json({ commit: env.BUILD_COMMIT ?? "unknown", bundle: env.BUNDLE_HASH ?? "unknown" });
    }
    if (request.method === "GET" && url.pathname === "/.well-known/leveret-keys.json") return publicKeys();
    if (request.method === "POST" && url.pathname === "/hook") return relay(request, env);
    return new Response("not found", { status: 404 });
  },
};
