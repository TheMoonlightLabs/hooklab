/**
 * HookLab Cloudflare Worker API
 * Stateless, zero-storage webhook signature verification, signing & payload diff API.
 */

import { signWebhook, verifyWebhook, listProviders, MAX_PAYLOAD_BYTES } from '../src/providers.mjs';
import { diffPayloads } from '../src/diff.mjs';
import { buildCurlCommand } from '../src/curl.mjs';

const MAX_REQUEST_BODY_BYTES = 320 * 1024;
const MAX_BATCH_ITEMS = 50;

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Max-Age': '86400',
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

async function readJsonBody(request) {
  const contentLength = request.headers.get('content-length');
  if (contentLength && Number(contentLength) > MAX_REQUEST_BODY_BYTES) {
    throw Object.assign(new Error(`Request body exceeds limit of ${MAX_REQUEST_BODY_BYTES} bytes.`), { code: 'BODY_TOO_LARGE', status: 413 });
  }
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_REQUEST_BODY_BYTES) {
    throw Object.assign(new Error(`Request body exceeds limit of ${MAX_REQUEST_BODY_BYTES} bytes.`), { code: 'BODY_TOO_LARGE', status: 413 });
  }
  if (!text.trim()) throw Object.assign(new Error('Request body is empty; expected JSON object.'), { code: 'EMPTY_BODY', status: 400 });
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw Object.assign(new Error(`Malformed JSON body: ${err.message}`), { code: 'INVALID_JSON', status: 400 });
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw Object.assign(new Error('Request body must be a JSON object.'), { code: 'INVALID_BODY', status: 400 });
  }
  return parsed;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS_HEADERS });

    if (request.method === 'GET' && (pathname === '/' || pathname === '/v1/health')) {
      return jsonResponse({
        service: 'hooklab',
        version: '0.2.0',
        status: 'ok',
        maxPayloadBytes: MAX_PAYLOAD_BYTES,
        endpoints: ['GET /v1/health', 'GET /v1/providers', 'POST /v1/sign', 'POST /v1/verify', 'POST /v1/batch-verify', 'POST /v1/diff'],
        repo: 'https://github.com/TheMoonlightLabs/hooklab',
      });
    }

    if (request.method === 'GET' && pathname === '/v1/providers') {
      return jsonResponse({ ok: true, providers: listProviders() });
    }

    try {
      if (request.method === 'POST' && pathname === '/v1/sign') {
        const body = await readJsonBody(request);
        const result = await signWebhook({ provider: body.provider, payload: body.payload, secret: body.secret, timestamp: body.timestamp, webhookId: body.webhookId });
        const curl = buildCurlCommand({
          url: typeof body.targetUrl === 'string' && body.targetUrl.trim() ? body.targetUrl.trim() : 'http://localhost:3000/webhooks',
          headers: result.headers,
          payload: body.payload,
        });
        return jsonResponse({ ok: true, ...result, curl });
      }

      if (request.method === 'POST' && pathname === '/v1/verify') {
        const body = await readJsonBody(request);
        const result = await verifyWebhook({
          provider: body.provider,
          payload: body.payload,
          secret: body.secret,
          headers: body.headers,
          toleranceSeconds: body.toleranceSeconds,
          nowSeconds: body.nowSeconds,
        });
        return jsonResponse({ ok: true, ...result });
      }

      if (request.method === 'POST' && pathname === '/v1/batch-verify') {
        const body = await readJsonBody(request);
        if (!Array.isArray(body.items) || body.items.length === 0) {
          return jsonResponse({ ok: false, errorCode: 'INVALID_BATCH', error: '"items" must be a non-empty array of verification requests.' }, 400);
        }
        if (body.items.length > MAX_BATCH_ITEMS) {
          return jsonResponse({ ok: false, errorCode: 'BATCH_TOO_LARGE', error: `Batch exceeds maximum of ${MAX_BATCH_ITEMS} items.` }, 413);
        }
        const results = [];
        let validCount = 0;
        for (let i = 0; i < body.items.length; i++) {
          const item = body.items[i] || {};
          try {
            const res = await verifyWebhook({
              provider: item.provider ?? body.provider,
              payload: item.payload,
              secret: item.secret ?? body.secret,
              headers: item.headers,
              toleranceSeconds: item.toleranceSeconds ?? body.toleranceSeconds,
              nowSeconds: item.nowSeconds ?? body.nowSeconds,
            });
            if (res.valid) validCount++;
            results.push({ index: i, ...res });
          } catch (itemErr) {
            results.push({ index: i, valid: false, errorCode: itemErr.code || 'BAD_REQUEST', reason: itemErr.message });
          }
        }
        return jsonResponse({ ok: true, total: results.length, validCount, invalidCount: results.length - validCount, results });
      }

      if (request.method === 'POST' && pathname === '/v1/diff') {
        const body = await readJsonBody(request);
        if (body.before === undefined || body.after === undefined) {
          return jsonResponse({ ok: false, errorCode: 'MISSING_FIELDS', error: 'Both "before" and "after" fields are required.' }, 400);
        }
        return jsonResponse({ ok: true, ...diffPayloads(body.before, body.after) });
      }

      return jsonResponse({ ok: false, errorCode: 'NOT_FOUND', error: `Route ${request.method} ${pathname} not found.` }, 404);
    } catch (err) {
      const status = err.status || (err.code === 'PAYLOAD_TOO_LARGE' || err.code === 'BODY_TOO_LARGE' ? 413 : 400);
      return jsonResponse({ ok: false, errorCode: err.code || 'BAD_REQUEST', error: err.message || 'Invalid request.' }, status);
    }
  },
};
