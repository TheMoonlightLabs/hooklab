import { webcrypto } from "node:crypto";
import { performance } from "node:perf_hooks";

const { subtle } = webcrypto;
const encoder = new TextEncoder();

async function benchHmacSha256(iterations = 5000) {
  const secret = encoder.encode("whsec_hyperbench_test_secret_key_2025");
  const payload = encoder.encode(
    JSON.stringify({
      id: "evt_123456789",
      type: "invoice.paid",
      data: { amount_paid: 4200, currency: "usd" },
    })
  );

  const key = await subtle.importKey(
    "raw",
    secret,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );

  // Warmup
  for (let i = 0; i < 100; i++) {
    const sig = await subtle.sign("HMAC", key, payload);
    await subtle.verify("HMAC", key, sig, payload);
  }

  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    const sig = await subtle.sign("HMAC", key, payload);
    const ok = await subtle.verify("HMAC", key, sig, payload);
    if (!ok) throw new Error("Verification failed");
  }
  const elapsedMs = performance.now() - t0;
  const opsPerSec = Math.round((iterations / elapsedMs) * 1000);
  const avgUs = +((elapsedMs * 1000) / iterations).toFixed(2);

  return { iterations, elapsedMs: +elapsedMs.toFixed(2), opsPerSec, avgUs };
}

const result = await benchHmacSha256();
console.log(JSON.stringify({ ok: true, benchmark: "hooklab-hmac-sha256", ...result }, null, 2));
