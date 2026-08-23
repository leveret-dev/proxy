const encoder = new TextEncoder();

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function unbase64url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("invalid signature");
  const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

export function deliveryMessage(fields) {
  const strings = [fields.delivery, fields.repository, fields.event];
  if (!Number.isSafeInteger(fields.timestamp) || !Number.isSafeInteger(fields.installationId) ||
    strings.some((value) => typeof value !== "string" || !value || value.includes("\n")) ||
    !/^[0-9a-f]{64}$/.test(fields.bodyHash) || !/^[0-9a-f]{64}$/.test(fields.configHash)) {
    throw new Error("invalid delivery signature fields");
  }
  return [
    "v1",
    fields.timestamp,
    fields.delivery,
    fields.repository,
    fields.installationId,
    fields.event,
    fields.bodyHash,
    fields.configHash,
  ].join("\n");
}

export async function signDelivery(fields, privateJwk) {
  const key = await crypto.subtle.importKey("jwk", privateJwk, { name: "Ed25519" }, false, ["sign"]);
  return base64url(new Uint8Array(await crypto.subtle.sign("Ed25519", key, encoder.encode(deliveryMessage(fields)))));
}

export async function verifyDelivery(fields, signature, publicJwk) {
  try {
    const key = await crypto.subtle.importKey("jwk", publicJwk, { name: "Ed25519" }, false, ["verify"]);
    return crypto.subtle.verify("Ed25519", key, unbase64url(signature), encoder.encode(deliveryMessage(fields)));
  } catch {
    return false;
  }
}
