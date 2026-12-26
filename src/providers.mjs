/**
 * HookLab Core — Zero-dependency Web Crypto webhook signing & verification engine.
 * Runs identically in Node.js 22+, Cloudflare Workers, and modern browsers.
 */

export const MAX_PAYLOAD_BYTES = 256 * 1024; // 256 KiB
export const MAX_SECRET_BYTES = 4096;
export const DEFAULT_TOLERANCE_SECONDS = 300; // 5 minutes

const encoder = new TextEncoder();

export const PROVIDERS = {
  stripe: {
    id: 'stripe',
    name: 'Stripe',
    signatureHeader: 'stripe-signature',
    timestampHeader: null,
    idHeader: null,
    algorithm: 'HMAC-SHA256',
    encoding: 'hex',
    supportsReplayCheck: true,
    docsUrl: 'https://docs.stripe.com/webhooks/signatures',
    description: 'Stripe-Signature header (t=<unix>,v1=<hex>) over "<timestamp>.<rawBody>"',
  },
  github: {
    id: 'github',
    name: 'GitHub',
    signatureHeader: 'x-hub-signature-256',
    timestampHeader: null,
    idHeader: 'x-github-delivery',
    algorithm: 'HMAC-SHA256',
    encoding: 'hex',
    supportsReplayCheck: false,
    docsUrl: 'https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries',
    description: 'X-Hub-Signature-256 header (sha256=<hex>) over "<rawBody>"',
  },
  slack: {
    id: 'slack',
    name: 'Slack',
    signatureHeader: 'x-slack-signature',
    timestampHeader: 'x-slack-request-timestamp',
    idHeader: null,
    algorithm: 'HMAC-SHA256',
    encoding: 'hex',
    supportsReplayCheck: true,
    docsUrl: 'https://api.slack.com/authentication/verifying-requests-from-slack',
    description: 'X-Slack-Signature (v0=<hex>) + X-Slack-Request-Timestamp over "v0:<timestamp>:<rawBody>"',
  },
  linear: {
    id: 'linear',
    name: 'Linear',
    signatureHeader: 'linear-signature',
    timestampHeader: null,
    idHeader: 'linear-delivery',
    algorithm: 'HMAC-SHA256',
    encoding: 'hex',
    supportsReplayCheck: false,
    docsUrl: 'https://developers.linear.app/docs/graphql/webhooks',
    description: 'Linear-Signature header (<hex>) over "<rawBody>"',
  },
  'standard-webhooks': {
    id: 'standard-webhooks',
    name: 'Standard Webhooks (Svix)',
    signatureHeader: 'webhook-signature',
    timestampHeader: 'webhook-timestamp',
    idHeader: 'webhook-id',
    algorithm: 'HMAC-SHA256',
    encoding: 'base64',
    supportsReplayCheck: true,
    docsUrl: 'https://www.standardwebhooks.com/',
    description: 'webhook-id + webhook-timestamp + webhook-signature (v1,<base64>) over "<id>.<timestamp>.<rawBody>"',
  },
};

export function listProviders() {
  return Object.values(PROVIDERS);
}

/**
 * Constant-time byte array comparison to prevent timing side-channels.
 */
export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) {
    return false;
  }
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    const ba = i < a.length ? a[i] : 0;
    const bb = i < b.length ? b[i] : 0;
    diff |= ba ^ bb;
  }
  return diff === 0;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  if (typeof b64 !== 'string' || b64.length === 0) return null;
  try {
    if (typeof Buffer !== 'undefined') {
      const normalized = b64.replace(/\s+/g, '');
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized) || normalized.length % 4 !== 0) {
        return null;
      }
      return new Uint8Array(Buffer.from(normalized, 'base64'));
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function normalizeHeaders(headers) {
  const out = {};
  if (!headers || typeof headers !== 'object') return out;
  for (const [k, v] of Object.entries(headers)) {
    if (v !== undefined && v !== null) {
      out[String(k).toLowerCase().trim()] = String(v).trim();
    }
  }
  return out;
}

function getSecretBytes(providerId, secret) {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw createError('MISSING_SECRET', 'Webhook signing secret is required.');
  }
  const rawBytes = encoder.encode(secret);
  if (rawBytes.length > MAX_SECRET_BYTES) {
    throw createError('SECRET_TOO_LARGE', `Secret exceeds maximum length of ${MAX_SECRET_BYTES} bytes.`);
  }
  if (providerId === 'standard-webhooks' && secret.startsWith('whsec_')) {
    const decoded = base64ToBytes(secret.slice('whsec_'.length));
    if (!decoded || decoded.length === 0) {
      throw createError('INVALID_SECRET', 'Invalid base64 payload after whsec_ prefix.');
    }
    return decoded;
  }
  return rawBytes;
}

async function hmacSha256(keyBytes, message) {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(message));
  return new Uint8Array(sigBuf);
}

function createError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function parseStrictUnixTimestamp(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const s = String(raw).trim();
  if (!/^\d{9,12}$/.test(s)) return null;
  const num = Number(s);
  if (!Number.isSafeInteger(num) || num <= 0) return null;
  return num;
}

function checkBounds(providerId, payload) {
  const spec = PROVIDERS[providerId];
  if (!spec) {
    throw createError(
      'UNSUPPORTED_PROVIDER',
      `Unsupported provider "${providerId}". Supported: ${Object.keys(PROVIDERS).join(', ')}.`
    );
  }
  if (typeof payload !== 'string') {
    throw createError('INVALID_PAYLOAD', 'Payload must be a raw UTF-8 string.');
  }
  const payloadBytes = encoder.encode(payload).length;
  if (payloadBytes > MAX_PAYLOAD_BYTES) {
    throw createError(
      'PAYLOAD_TOO_LARGE',
      `Payload is ${payloadBytes} bytes, exceeding limit of ${MAX_PAYLOAD_BYTES} bytes.`
    );
  }
  return { spec, payloadBytes };
}

/**
 * Sign a raw webhook payload for a given provider.
 */
export async function signWebhook({
  provider,
  payload,
  secret,
  timestamp,
  webhookId,
} = {}) {
  const { spec, payloadBytes } = checkBounds(provider, payload);
  const keyBytes = getSecretBytes(provider, secret);
  const ts = timestamp !== undefined && timestamp !== null
    ? parseStrictUnixTimestamp(timestamp)
    : Math.floor(Date.now() / 1000);

  if (spec.supportsReplayCheck && ts === null) {
    throw createError('INVALID_TIMESTAMP', 'Timestamp must be a valid Unix epoch integer in seconds.');
  }

  let signingInput;
  let headers;
  let signature;

  if (provider === 'stripe') {
    signingInput = `${ts}.${payload}`;
    const digest = await hmacSha256(keyBytes, signingInput);
    signature = bytesToHex(digest);
    headers = {
      'Content-Type': 'application/json',
      'Stripe-Signature': `t=${ts},v1=${signature}`,
    };
  } else if (provider === 'github') {
    signingInput = payload;
    const digest = await hmacSha256(keyBytes, signingInput);
    signature = bytesToHex(digest);
    headers = {
      'Content-Type': 'application/json',
      'X-Hub-Signature-256': `sha256=${signature}`,
      'X-GitHub-Delivery': webhookId || `msg_${ts}_hooklab`,
      'X-GitHub-Event': 'push',
    };
  } else if (provider === 'slack') {
    signingInput = `v0:${ts}:${payload}`;
    const digest = await hmacSha256(keyBytes, signingInput);
    signature = bytesToHex(digest);
    headers = {
      'Content-Type': 'application/json',
      'X-Slack-Request-Timestamp': String(ts),
      'X-Slack-Signature': `v0=${signature}`,
    };
  } else if (provider === 'linear') {
    signingInput = payload;
    const digest = await hmacSha256(keyBytes, signingInput);
    signature = bytesToHex(digest);
    headers = {
      'Content-Type': 'application/json',
      'Linear-Signature': signature,
      'Linear-Delivery': webhookId || `lin_${ts}_hooklab`,
    };
  } else if (provider === 'standard-webhooks') {
    const id = (webhookId && String(webhookId).trim()) || `msg_${ts}_hooklab`;
    signingInput = `${id}.${ts}.${payload}`;
    const digest = await hmacSha256(keyBytes, signingInput);
    signature = bytesToBase64(digest);
    headers = {
      'Content-Type': 'application/json',
      'webhook-id': id,
      'webhook-timestamp': String(ts),
      'webhook-signature': `v1,${signature}`,
    };
  }

  return {
    provider,
    algorithm: spec.algorithm,
    encoding: spec.encoding,
    timestamp: spec.supportsReplayCheck ? ts : null,
    payloadBytes,
    headers,
    signature,
  };
}

/**
 * Verify a raw webhook payload and headers for a given provider.
 * Returns a structured diagnostic object rather than throwing on verification failures.
 */
export async function verifyWebhook({
  provider,
  payload,
  secret,
  headers,
  nowSeconds,
  toleranceSeconds = DEFAULT_TOLERANCE_SECONDS,
} = {}) {
  const { spec, payloadBytes } = checkBounds(provider, payload);
  const keyBytes = getSecretBytes(provider, secret);
  const norm = normalizeHeaders(headers);
  const now = nowSeconds !== undefined && nowSeconds !== null
    ? Number(nowSeconds)
    : Math.floor(Date.now() / 1000);
  const tol = Number(toleranceSeconds);
  if (!Number.isFinite(tol) || tol < 0) {
    throw createError('INVALID_TOLERANCE', 'toleranceSeconds must be a non-negative number.');
  }

  const baseResult = {
    valid: false,
    provider,
    algorithm: spec.algorithm,
    payloadBytes,
    timestamp: null,
    skewSeconds: null,
    matchedSignatureCount: 0,
    errorCode: null,
    reason: null,
  };

  const sigHeader = norm[spec.signatureHeader];
  if (!sigHeader) {
    return {
      ...baseResult,
      errorCode: 'MISSING_HEADER',
      reason: `Missing required header "${spec.signatureHeader}".`,
    };
  }

  let ts = null;
  let signingInput = '';
  let candidateBytesList = [];

  if (provider === 'stripe') {
    const parts = sigHeader.split(',').map((p) => p.trim()).filter(Boolean);
    const v1Sigs = [];
    for (const part of parts) {
      const eqIdx = part.indexOf('=');
      if (eqIdx <= 0) continue;
      const k = part.slice(0, eqIdx).trim();
      const v = part.slice(eqIdx + 1).trim();
      if (k === 't' && ts === null) {
        ts = parseStrictUnixTimestamp(v);
      } else if (k === 'v1') {
        v1Sigs.push(v);
      }
    }
    if (ts === null) {
      return {
        ...baseResult,
        errorCode: 'INVALID_TIMESTAMP',
        reason: 'Missing or invalid "t=" Unix timestamp in Stripe-Signature header.',
      };
    }
    if (v1Sigs.length === 0) {
      return {
        ...baseResult,
        timestamp: ts,
        errorCode: 'MALFORMED_SIGNATURE_HEADER',
        reason: 'No "v1=" signature entries found in Stripe-Signature header.',
      };
    }
    signingInput = `${ts}.${payload}`;
    candidateBytesList = v1Sigs.map(hexToBytes).filter(Boolean);
  } else if (provider === 'github') {
    if (!sigHeader.startsWith('sha256=')) {
      return {
        ...baseResult,
        errorCode: 'MALFORMED_SIGNATURE_HEADER',
        reason: 'X-Hub-Signature-256 must start with "sha256=".',
      };
    }
    const decoded = hexToBytes(sigHeader.slice('sha256='.length));
    if (decoded) candidateBytesList = [decoded];
    signingInput = payload;
  } else if (provider === 'slack') {
    const tsRaw = norm[spec.timestampHeader];
    ts = parseStrictUnixTimestamp(tsRaw);
    if (ts === null) {
      return {
        ...baseResult,
        errorCode: 'INVALID_TIMESTAMP',
        reason: `Missing or invalid "${spec.timestampHeader}" Unix timestamp header.`,
      };
    }
    if (!sigHeader.startsWith('v0=')) {
      return {
        ...baseResult,
        timestamp: ts,
        errorCode: 'MALFORMED_SIGNATURE_HEADER',
        reason: 'X-Slack-Signature must start with "v0=".',
      };
    }
    const decoded = hexToBytes(sigHeader.slice('v0='.length));
    if (decoded) candidateBytesList = [decoded];
    signingInput = `v0:${ts}:${payload}`;
  } else if (provider === 'linear') {
    const decoded = hexToBytes(sigHeader);
    if (decoded) candidateBytesList = [decoded];
    signingInput = payload;
  } else if (provider === 'standard-webhooks') {
    const id = norm[spec.idHeader];
    if (!id) {
      return {
        ...baseResult,
        errorCode: 'MISSING_HEADER',
        reason: `Missing required header "${spec.idHeader}".`,
      };
    }
    const tsRaw = norm[spec.timestampHeader];
    ts = parseStrictUnixTimestamp(tsRaw);
    if (ts === null) {
      return {
        ...baseResult,
        errorCode: 'INVALID_TIMESTAMP',
        reason: `Missing or invalid "${spec.timestampHeader}" Unix timestamp header.`,
      };
    }
    const entries = sigHeader.split(/\s+/).filter(Boolean);
    for (const entry of entries) {
      if (entry.startsWith('v1,')) {
        const decoded = base64ToBytes(entry.slice(3));
        if (decoded) candidateBytesList.push(decoded);
      }
    }
    if (candidateBytesList.length === 0) {
      return {
        ...baseResult,
        timestamp: ts,
        errorCode: 'MALFORMED_SIGNATURE_HEADER',
        reason: 'No valid "v1,<base64>" signature found in webhook-signature header.',
      };
    }
    signingInput = `${id}.${ts}.${payload}`;
  }

  // Replay window check (when provider supports timestamps and tolerance > 0)
  let skewSeconds = null;
  if (spec.supportsReplayCheck && ts !== null) {
    skewSeconds = now - ts;
    if (tol > 0) {
      if (skewSeconds > tol) {
        return {
          ...baseResult,
          timestamp: ts,
          skewSeconds,
          errorCode: 'TIMESTAMP_EXPIRED',
          reason: `Webhook timestamp is ${skewSeconds}s old (tolerance: ${tol}s). Possible replay attack.`,
        };
      }
      if (skewSeconds < -tol) {
        return {
          ...baseResult,
          timestamp: ts,
          skewSeconds,
          errorCode: 'TIMESTAMP_FUTURE',
          reason: `Webhook timestamp is ${Math.abs(skewSeconds)}s in the future (tolerance: ${tol}s).`,
        };
      }
    }
  }

  if (candidateBytesList.length === 0) {
    return {
      ...baseResult,
      timestamp: ts,
      skewSeconds,
      errorCode: 'MALFORMED_SIGNATURE_HEADER',
      reason: 'Signature value could not be decoded.',
    };
  }

  const expectedBytes = await hmacSha256(keyBytes, signingInput);
  let matched = 0;
  for (const candidate of candidateBytesList) {
    if (timingSafeEqualBytes(expectedBytes, candidate)) {
      matched++;
    }
  }

  if (matched > 0) {
    return {
      ...baseResult,
      valid: true,
      timestamp: ts,
      skewSeconds,
      matchedSignatureCount: matched,
    };
  }

  return {
    ...baseResult,
    timestamp: ts,
    skewSeconds,
    errorCode: 'SIGNATURE_MISMATCH',
    reason: 'HMAC-SHA256 digest did not match any provided signature. Check secret and exact raw body.',
  };
}
