const encoder = new TextEncoder();
const decoder = new TextDecoder();

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function unbase64url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("invalid base64url");
  const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

export async function sealJson(value, publicJwk, kid) {
  if (!kid || publicJwk?.kty !== "RSA") throw new Error("invalid encryption key");
  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    publicJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  const protectedPart = base64url(encoder.encode(JSON.stringify({ v: 1, alg: "RSA-OAEP-256", enc: "A256GCM", kid })));
  const contentKey = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await crypto.subtle.importKey("raw", contentKey, "AES-GCM", false, ["encrypt"]);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(protectedPart), tagLength: 128 },
    aesKey,
    encoder.encode(JSON.stringify(value)),
  ));
  const wrappedKey = new Uint8Array(await crypto.subtle.encrypt("RSA-OAEP", cryptoKey, contentKey));
  const ciphertext = encrypted.subarray(0, -16);
  const tag = encrypted.subarray(-16);
  return [protectedPart, base64url(wrappedKey), base64url(iv), base64url(ciphertext), base64url(tag)].join(".");
}

export async function openJson(compact, privateKeys) {
  const parts = compact.split(".");
  if (parts.length !== 5 || parts.some((part) => !part)) throw new Error("invalid compact JWE");
  const [protectedPart, wrappedPart, ivPart, ciphertextPart, tagPart] = parts;
  let header;
  try {
    header = JSON.parse(decoder.decode(unbase64url(protectedPart)));
  } catch {
    throw new Error("invalid protected header");
  }
  if (header?.v !== 1 || header?.alg !== "RSA-OAEP-256" || header?.enc !== "A256GCM" || typeof header?.kid !== "string") {
    throw new Error("unsupported compact JWE");
  }
  const privateJwk = privateKeys[header.kid];
  if (!privateJwk) throw new Error("unknown encryption key");
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"],
  );
  const contentKey = await crypto.subtle.decrypt("RSA-OAEP", privateKey, unbase64url(wrappedPart));
  const aesKey = await crypto.subtle.importKey("raw", contentKey, "AES-GCM", false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: unbase64url(ivPart),
      additionalData: encoder.encode(protectedPart),
      tagLength: 128,
    },
    aesKey,
    new Uint8Array([...unbase64url(ciphertextPart), ...unbase64url(tagPart)]),
  );
  return JSON.parse(decoder.decode(plaintext));
}
