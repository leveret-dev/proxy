import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";
import { deliveryMessage, signDelivery, verifyDelivery } from "../src/delivery.js";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicJwk = publicKey.export({ format: "jwk" });
const privateJwk = privateKey.export({ format: "jwk" });
const fields = {
  timestamp: 1787486400,
  delivery: "delivery-1",
  repository: "leveret-dev/leveret",
  installationId: 42,
  event: "pull_request",
  bodyHash: "a".repeat(64),
  configHash: "b".repeat(64),
};

test("delivery signature covers the fixed v1 contract", async () => {
  assert.equal(
    deliveryMessage(fields),
    `v1\n1787486400\ndelivery-1\nleveret-dev/leveret\n42\npull_request\n${"a".repeat(64)}\n${"b".repeat(64)}`,
  );
  const signature = await signDelivery(fields, privateJwk);
  assert.equal(await verifyDelivery(fields, signature, publicJwk), true);
  assert.equal(await verifyDelivery({ ...fields, event: "push" }, signature, publicJwk), false);
});
