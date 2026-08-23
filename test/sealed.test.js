import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";
import { openJson, sealJson } from "../public/setup/sealed.js";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicJwk = publicKey.export({ format: "jwk" });
const privateJwk = privateKey.export({ format: "jwk" });

test("compact JWE seals endpoint JSON with fresh authenticated ciphertext", async () => {
  const value = { endpoint: "https://box.example/hook" };
  const first = await sealJson(value, publicJwk, "enc-test");
  const second = await sealJson(value, publicJwk, "enc-test");

  assert.notEqual(first, second);
  assert.equal(first.split(".").length, 5);
  assert.deepEqual(await openJson(first, { "enc-test": privateJwk }), value);
});

test("compact JWE fails closed on tampering and unknown keys", async () => {
  const compact = await sealJson({ endpoint: "https://box.example/hook" }, publicJwk, "enc-test");
  const parts = compact.split(".");
  parts[3] = `${parts[3].slice(0, -1)}${parts[3].endsWith("A") ? "B" : "A"}`;

  await assert.rejects(openJson(parts.join("."), { "enc-test": privateJwk }));
  await assert.rejects(openJson(compact, {}), /unknown encryption key/);
});

test("decryption key overlap supports rotation and retirement", async () => {
  const next = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const oldCompact = await sealJson({ endpoint: "https://old.example/hook" }, publicJwk, "enc-old");
  const newCompact = await sealJson(
    { endpoint: "https://new.example/hook" },
    next.publicKey.export({ format: "jwk" }),
    "enc-new",
  );
  const overlap = {
    "enc-old": privateJwk,
    "enc-new": next.privateKey.export({ format: "jwk" }),
  };
  assert.equal((await openJson(oldCompact, overlap)).endpoint, "https://old.example/hook");
  assert.equal((await openJson(newCompact, overlap)).endpoint, "https://new.example/hook");
  await assert.rejects(openJson(oldCompact, { "enc-new": overlap["enc-new"] }), /unknown encryption key/);
});
