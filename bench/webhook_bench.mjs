import { performance } from "node:perf_hooks";
import { signWebhook, verifyWebhook } from "../src/providers.mjs";

const secret = "whsec_dGVzdF9zZWNyZXRfa2V5XzIwMjVfaHlwZXJiZW5jaA==";
const payload = JSON.stringify({
  id: "evt_123456789",
  type: "invoice.paid",
  data: { amount_paid: 4200, currency: "usd" },
});

async function benchProvider(provider, iterations = 1000) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const webhookId = "msg_bench_001";

  // Warmup
  for (let i = 0; i < 25; i++) {
    const signed = await signWebhook({
      provider,
      payload,
      secret,
      timestamp: nowSeconds,
      webhookId,
    });
    await verifyWebhook({
      provider,
      payload,
      headers: signed.headers,
      secret,
      nowSeconds,
    });
  }

  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    const signed = await signWebhook({
      provider,
      payload,
      secret,
      timestamp: nowSeconds,
      webhookId,
    });
    const res = await verifyWebhook({
      provider,
      payload,
      headers: signed.headers,
      secret,
      nowSeconds,
    });
    if (!res.valid) throw new Error(`Verification failed for ${provider}`);
  }
  const elapsedMs = performance.now() - t0;
  const opsPerSec = Math.round((iterations / elapsedMs) * 1000);
  const avgUs = +((elapsedMs * 1000) / iterations).toFixed(2);

  return { provider, iterations, elapsedMs: +elapsedMs.toFixed(2), opsPerSec, avgUs };
}

const results = [];
for (const provider of ["stripe", "github", "standard-webhooks"]) {
  results.push(await benchProvider(provider, 1000));
}

console.log(JSON.stringify({ ok: true, benchmark: "hooklab-providers", results }, null, 2));
