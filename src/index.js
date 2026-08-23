import { parse } from "yaml";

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

async function installationToken(env, installationId, repository) {
  const privateKey = typeof env.APP_PRIVATE_KEY === "string"
    ? env.APP_PRIVATE_KEY
    : await env.APP_PRIVATE_KEY?.get();
  if (!privateKey) throw new Error("App private key missing");
  const response = await fetch(`${GITHUB_API}/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    redirect: "error",
    headers: { ...GITHUB_HEADERS, Authorization: `Bearer ${await appJwt(env.APP_ID, privateKey)}`, "content-type": "application/json" },
    body: JSON.stringify({
      repositories: [repository.split("/")[1]],
      permissions: { contents: "read", pull_requests: "write" },
    }),
  });
  if (!response.ok) throw new Error("installation token request failed");
  const result = await response.json();
  if (typeof result.token !== "string") throw new Error("installation token missing");
  return result.token;
}

async function repositoryEndpoint(repository, branch, token) {
  const response = await fetch(
    `${GITHUB_API}/repos/${repository}/contents/.leveret.yml?ref=${encodeURIComponent(branch)}`,
    { redirect: "error", headers: { ...GITHUB_HEADERS, Authorization: `Bearer ${token}` } },
  );
  if (!response.ok) throw new Error("repository configuration unavailable");
  const result = await response.json();
  if (result.type !== "file" || result.encoding !== "base64" || typeof result.content !== "string") {
    throw new Error("repository configuration invalid");
  }
  const content = Uint8Array.from(atob(result.content.replace(/\s/g, "")), (character) => character.charCodeAt(0));
  const config = parse(decoder.decode(content));
  if (!config || typeof config.endpoint !== "string") throw new Error("repository endpoint missing");
  return config.endpoint;
}

export function publicEndpointProblem(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return "invalid URL";
  }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) return "endpoint must be a credential-free HTTPS URL";
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const octets = host.split(".");
  const ipv4 = octets.length === 4 && octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255);
  if (ipv4) {
    const [a, b] = octets.map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return host;
  }
  if (host === "localhost" || host === "::" || host === "::1" || host.startsWith("::ffff:") || host.endsWith(".local") ||
    host.endsWith(".internal") || !host.includes(".") || /^(fc|fd|fe8|fe9|fea|feb)/.test(host)) return host;
  return null;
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

async function relay(request, env) {
  const signature = request.headers.get("x-hub-signature-256");
  const event = request.headers.get("x-github-event");
  if (!signature) return new Response("missing signature", { status: 401 });
  if (!event) return new Response("missing event", { status: 400 });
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

  try {
    const token = await installationToken(env, installationId, repository);
    const endpoint = await repositoryEndpoint(repository, branch, token);
    if (publicEndpointProblem(endpoint)) return new Response("unsafe endpoint", { status: 422 });
    const challenge = await fetch(appendedUrl(endpoint, "/.well-known/leveret", { repo: repository, iid: installationId }), {
      method: "GET",
      redirect: "manual",
    });
    if (!challenge.ok) throw new Error("endpoint challenge failed");
    const forwarded = await fetch(endpoint, {
      method: "POST",
      redirect: "manual",
      headers: {
        Authorization: `Bearer ${token}`,
        "content-type": request.headers.get("content-type") ?? "application/json",
        "x-github-delivery": request.headers.get("x-github-delivery") ?? "",
        "x-github-event": event,
        "x-leveret-repository": repository,
      },
      body,
    });
    if (!forwarded.ok) throw new Error("endpoint delivery failed");
    return new Response(null, { status: 202 });
  } catch {
    return new Response("relay unavailable", { status: 502 });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/version") {
      return json({ commit: env.BUILD_COMMIT ?? "unknown", bundle: env.BUNDLE_HASH ?? "unknown" });
    }
    if (request.method === "POST" && url.pathname === "/hook") return relay(request, env);
    return new Response("not found", { status: 404 });
  },
};
