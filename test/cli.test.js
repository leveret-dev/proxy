import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { parse } from "yaml";
import { openJson } from "../public/setup/sealed.js";

test("manual POSIX flow reads endpoint from stdin and emits interoperable YAML", async () => {
  const root = mkdtempSync(join(tmpdir(), "leveret-seal-cli-"));
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyset = join(root, "keys.json");
  writeFileSync(keyset, JSON.stringify({
    encryption: [{ kid: "enc-test", status: "current", jwk: publicKey.export({ format: "jwk" }) }],
  }));
  try {
    const result = spawnSync(process.execPath, ["bin/leveret-seal.js", "--keyset", keyset], {
      cwd: new URL("..", import.meta.url),
      input: "https://box.example/hook\n",
      encoding: "utf8",
    });
    assert.equal(result.status, 0, result.stderr);
    const compact = parse(result.stdout).relay.endpoint_jwe;
    assert.deepEqual(
      await openJson(compact, { "enc-test": privateKey.export({ format: "jwk" }) }),
      { endpoint: "https://box.example/hook" },
    );
    assert.doesNotMatch(result.stderr, /box\.example/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
