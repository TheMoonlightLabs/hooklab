/**
 * HookLab cURL Generator — Produces POSIX shell-safe curl commands for signed webhooks.
 */

export function shellQuote(str) {
  return `'${String(str).replace(/'/g, `'\\''`)}'`;
}

export function buildCurlCommand({ url = 'http://localhost:3000/webhooks', headers = {}, payload = '' }) {
  const lines = [`curl -X POST ${shellQuote(url)}`];
  for (const [key, value] of Object.entries(headers)) {
    lines.push(`  -H ${shellQuote(`${key}: ${value}`)}`);
  }
  lines.push(`  --data-raw ${shellQuote(payload)}`);
  return lines.join(' \\\n');
}
