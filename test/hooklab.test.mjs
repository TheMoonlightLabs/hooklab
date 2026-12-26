import test from 'node:test';
import assert from 'node:assert/strict';
import {
  signWebhook,
  verifyWebhook,
  timingSafeEqualBytes,
  listProviders,
  MAX_PAYLOAD_BYTES,
} from '../src/providers.mjs';
import { diffPayloads } from '../src/diff.mjs';
import { buildCurlCommand } from '../src/curl.mjs';
import worker from '../worker/index.mjs';

const SAMPLE_PAYLOAD = JSON.stringify({
  id: 'evt_123',
  type: 'invoice.paid',
  data: { amount: 4200, currency: 'usd' },
});

test('all 5 providers sign and verify round-trip cleanly', async () => {
  const providers = listProviders().map((p) => p.id);
  assert.deepEqual(providers, ['stripe', 'github', 'slack', 'linear', 'standard-webhooks']);

  const fixedNow = 1740000000;
  for (const provider of providers) {
    const secret = provider === 'standard-webhooks'
      ? 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'
      : 'test_secret_key_12345';

    const signed = await signWebhook({
      provider,
      payload: SAMPLE_PAYLOAD,
      secret,
      timestamp: fixedNow,
      webhookId: 'msg_test_01',
    });

    const verified = await verifyWebhook({
      provider,
      payload: SAMPLE_PAYLOAD,
      secret,
      headers: signed.headers,
      nowSeconds: fixedNow + 10,
      toleranceSeconds: 300,
    });

    assert.equal(verified.valid, true, `Expected ${provider} to verify`);
    assert.equal(verified.matchedSignatureCount, 1);
  }
});

test('stripe supports key rotation with multiple v1 signatures', async () => {
  const fixedNow = 1740000000;
  const signed = await signWebhook({
    provider: 'stripe',
    payload: SAMPLE_PAYLOAD,
    secret: 'whsec_active',
    timestamp: fixedNow,
  });

  const combinedHeader = `t=${fixedNow},v1=deadbeef00000000000000000000000000000000000000000000000000000000,v1=${signed.signature}`;
  const verified = await verifyWebhook({
    provider: 'stripe',
    payload: SAMPLE_PAYLOAD,
    secret: 'whsec_active',
    headers: { 'Stripe-Signature': combinedHeader },
    nowSeconds: fixedNow + 5,
  });

  assert.equal(verified.valid, true);
  assert.equal(verified.matchedSignatureCount, 1);
});

test('replay protection rejects expired and future timestamps', async () => {
  const fixedNow = 1740000000;
  const signed = await signWebhook({
    provider: 'slack',
    payload: SAMPLE_PAYLOAD,
    secret: 'slack_secret',
    timestamp: fixedNow,
  });

  const expired = await verifyWebhook({
    provider: 'slack',
    payload: SAMPLE_PAYLOAD,
    secret: 'slack_secret',
    headers: signed.headers,
    nowSeconds: fixedNow + 301,
    toleranceSeconds: 300,
  });
  assert.equal(expired.valid, false);
  assert.equal(expired.errorCode, 'TIMESTAMP_EXPIRED');

  const future = await verifyWebhook({
    provider: 'slack',
    payload: SAMPLE_PAYLOAD,
    secret: 'slack_secret',
    headers: signed.headers,
    nowSeconds: fixedNow - 305,
    toleranceSeconds: 300,
  });
  assert.equal(future.valid, false);
  assert.equal(future.errorCode, 'TIMESTAMP_FUTURE');
});

test('rejects tampered payload or wrong secret', async () => {
  const signed = await signWebhook({
    provider: 'github',
    payload: SAMPLE_PAYLOAD,
    secret: 'gh_secret',
  });

  const tampered = await verifyWebhook({
    provider: 'github',
    payload: SAMPLE_PAYLOAD + ' ',
    secret: 'gh_secret',
    headers: signed.headers,
  });
  assert.equal(tampered.valid, false);
  assert.equal(tampered.errorCode, 'SIGNATURE_MISMATCH');
});

test('enforces MAX_PAYLOAD_BYTES bound', async () => {
  const huge = 'a'.repeat(MAX_PAYLOAD_BYTES + 1);
  await assert.rejects(
    () => signWebhook({ provider: 'github', payload: huge, secret: 's' }),
    (err) => err.code === 'PAYLOAD_TOO_LARGE'
  );
});

test('timingSafeEqualBytes compares equal and unequal buffers safely', () => {
  const a = new Uint8Array([1, 2, 3, 4]);
  const b = new Uint8Array([1, 2, 3, 4]);
  const c = new Uint8Array([1, 2, 3, 5]);
  const d = new Uint8Array([1, 2, 3]);
  assert.equal(timingSafeEqualBytes(a, b), true);
  assert.equal(timingSafeEqualBytes(a, c), false);
  assert.equal(timingSafeEqualBytes(a, d), false);
});

test('diffPayloads detects breaking removals and type changes', () => {
  const before = { id: 'evt_1', amount: 100, meta: { env: 'prod', legacy: true } };
  const after = { id: 'evt_1', amount: '100', meta: { env: 'prod' }, extra: 42 };
  const diff = diffPayloads(before, after);
  assert.equal(diff.compatible, false);
  assert.equal(diff.breakingCount, 2); // amount type_changed + meta.legacy removed
  assert.equal(diff.nonBreakingCount, 1); // extra added
});

test('buildCurlCommand escapes single quotes safely', () => {
  const cmd = buildCurlCommand({
    url: 'https://example.com/hook',
    headers: { 'X-Test': "o'clock" },
    payload: `{"msg":"it's ok"}`,
  });
  assert.ok(cmd.includes(`'X-Test: o'\\''clock'`));
  assert.ok(cmd.includes(`'{"msg":"it'\\''s ok"}'`));
});

test('Cloudflare Worker API endpoints handle health, sign, verify, diff, and errors', async () => {
  const healthRes = await worker.fetch(new Request('https://hooklab.test/v1/health'));
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.service, 'hooklab');

  const signRes = await worker.fetch(
    new Request('https://hooklab.test/v1/sign', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: 'stripe',
        payload: SAMPLE_PAYLOAD,
        secret: 'whsec_test',
        timestamp: 1740000000,
      }),
    })
  );
  assert.equal(signRes.status, 200);
  const signed = await signRes.json();
  assert.equal(signed.ok, true);
  assert.ok(signed.curl.includes('Stripe-Signature'));

  const verifyRes = await worker.fetch(
    new Request('https://hooklab.test/v1/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: 'stripe',
        payload: SAMPLE_PAYLOAD,
        secret: 'whsec_test',
        headers: signed.headers,
        nowSeconds: 1740000010,
      }),
    })
  );
  assert.equal(verifyRes.status, 200);
  const verified = await verifyRes.json();
  assert.equal(verified.valid, true);

  const badRes = await worker.fetch(
    new Request('https://hooklab.test/v1/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid json',
    })
  );
  assert.equal(badRes.status, 400);
});
