export function publicEndpointProblem(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return "Enter a valid URL (for example, https://leveret.example.com/hook).";
  }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    return "Use an HTTPS URL without credentials, query parameters, or fragments.";
  }
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const octets = host.split(".");
  const ipv4 = octets.length === 4 && octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255);
  if (ipv4) {
    const [a, b] = octets.map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return `${host} is not a public hostname or IPv4 address.`;
  }
  if (host === "localhost" || host === "::" || host === "::1" || host.startsWith("::ffff:") || host.endsWith(".local") ||
    host.endsWith(".internal") || !host.includes(".") || /^(fc|fd|fe8|fe9|fea|feb)/.test(host)) return `${host} is not a public hostname or IPv4 address.`;
  return null;
}
