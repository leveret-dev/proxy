import { publicEndpointProblem } from "./endpoint.js";
import { KEYSET } from "./keys.js";
import { sealJson } from "./sealed.js";

history.replaceState(null, "", location.pathname);

const endpoint = document.querySelector("#endpoint");
const error = document.querySelector("#error");
const result = document.querySelector("#result");
const jweOutput = document.querySelector("#jwe");
const yamlOutput = document.querySelector("#yaml");
const status = document.querySelector("#status");
const currentKey = KEYSET.encryption.find((key) => key.status === "current");

async function copy(value, message) {
  await navigator.clipboard.writeText(value);
  status.textContent = message;
}

document.querySelector("#generate").addEventListener("click", async () => {
  const value = endpoint.value.trim();
  const problem = publicEndpointProblem(value);
  if (problem || !currentKey) {
    error.textContent = problem ? `Unsafe endpoint: ${problem}` : "No current encryption key is available.";
    result.hidden = true;
    return;
  }
  error.textContent = "";
  const sealed = await sealJson({ endpoint: value }, currentKey.jwk, currentKey.kid);
  const yaml = `relay:\n  endpoint_jwe: "${sealed}"\n`;
  jweOutput.value = sealed;
  yamlOutput.value = yaml;
  result.hidden = false;
  status.textContent = "Configuration generated locally.";
});

document.querySelector("#copy-jwe").addEventListener("click", () => copy(jweOutput.value, "Encrypted URL copied."));
document.querySelector("#copy-yaml").addEventListener("click", () => copy(yamlOutput.value, "YAML copied."));
document.querySelector("#download").addEventListener("click", () => {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([yamlOutput.value], { type: "application/yaml" }));
  link.download = ".leveret.yml";
  link.click();
  URL.revokeObjectURL(link.href);
  status.textContent = ".leveret.yml downloaded.";
});
