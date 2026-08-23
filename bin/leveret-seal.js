#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { createInterface } from "node:readline/promises";
import { stdin, stderr, stdout } from "node:process";
import { stringify } from "yaml";
import { publicEndpointProblem } from "../public/setup/endpoint.js";
import { sealJson } from "../public/setup/sealed.js";

async function keyset(argv) {
  const index = argv.indexOf("--keyset");
  if (index >= 0) {
    if (!argv[index + 1]) throw new Error("--keyset requires a file");
    return JSON.parse(await readFile(argv[index + 1], "utf8"));
  }
  const response = await fetch("https://proxy.leveret-dev.io/.well-known/leveret-keys.json", { redirect: "error" });
  if (!response.ok) throw new Error("could not fetch Leveret public keys");
  return response.json();
}

async function endpoint() {
  if (stdin.isTTY) {
    const prompt = createInterface({ input: stdin, output: stderr });
    try {
      return (await prompt.question("Public Leveret box URL: ")).trim();
    } finally {
      prompt.close();
    }
  }
  let value = "";
  for await (const chunk of stdin) value += chunk;
  return value.trim();
}

try {
  const value = await endpoint();
  const problem = publicEndpointProblem(value);
  if (problem) throw new Error(`unsafe endpoint: ${problem}`);
  const keys = await keyset(process.argv.slice(2));
  const current = keys.encryption?.find((key) => key.status === "current");
  if (!current?.jwk || !current.kid) throw new Error("current Leveret encryption key unavailable");
  const compact = await sealJson({ endpoint: value }, current.jwk, current.kid);
  stdout.write(stringify({ relay: { endpoint_jwe: compact } }));
} catch (error) {
  stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
