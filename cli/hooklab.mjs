#!/usr/bin/env node
/**
 * HookLab CLI — Zero-dependency webhook signer, verifier, and payload diff tool.
 */

import { readFileSync } from 'node:fs';
import { signWebhook, verifyWebhook, listProviders } from '../src/providers.mjs';
import { diffPayloads } from '../src/diff.mjs';
import { buildCurlCommand } from '../src/curl.mjs';

const HELP = `HookLab CLI — Webhook Signature Verifier, Signer & Payload Diff Studio

Usage:
  hooklab providers [--json]
  hooklab sign --provider <name> --secret <secret> (--payload <str> | --payload-file <path>) [--timestamp <unix>] [--id <msg_id>] [--url <target_url>] [--curl] [--json]
  hooklab verify --provider <name> --secret <secret> (--payload <str> | --payload-file <path>) --header <Name: Value> [--header ...] [--tolerance <sec>] [--now <unix>] [--json]
  hooklab diff --before <path|json> --after <path|json> [--json]

Providers:
  stripe, github, slack, linear, standard-webhooks

Exit codes:
  0  Success / valid signature / compatible diff
  1  Verification failed / breaking changes detected
  2  Invalid arguments or runtime error
`;

function parseArgs(argv) {
  const args = { _: [], headers: {} };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '-h' || token === '--help') {
      args.help = true;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--curl') {
      args.curl = true;
    } else if (token === '--header' || token === '-H') {
      const val = argv[++i];
      if (!val || !val.includes(':')) {
        throw new Error('Header must be formatted as "Name: Value".');
      }
      const idx = val.indexOf(':');
      const k = val.slice(0, idx).trim();
      const v = val.slice(idx + 1).trim();
      args.headers[k] = v;
    } else if (token.startsWith('--')) {
      const key = token.slice(2);
      const val = argv[++i];
      if (val === undefined) {
        throw new Error(`Missing value for --${key}`);
      }
      args[key] = val;
    } else {
      args._.push(token);
    }
  }
  return args;
}

function loadPayload(args) {
  if (args['payload-file']) {
    return readFileSync(args['payload-file'], 'utf8');
  }
  if (args.payload !== undefined) {
    return args.payload;
  }
  throw new Error('Provide either --payload <string> or --payload-file <path>.');
}

function loadJsonOrFile(value) {
  if (!value) throw new Error('Missing JSON string or file path.');
  const trimmed = value.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return trimmed;
  }
  return readFileSync(value, 'utf8');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];

  if (!cmd || args.help) {
    console.log(HELP);
    process.exit(0);
  }

  if (cmd === 'providers') {
    const providers = listProviders();
    if (args.json) {
      console.log(JSON.stringify({ providers }, null, 2));
    } else {
      for (const p of providers) {
        console.log(`${p.id.padEnd(18)} ${p.algorithm} (${p.encoding})  ${p.description}`);
      }
    }
    process.exit(0);
  }

  if (cmd === 'sign') {
    const payload = loadPayload(args);
    const result = await signWebhook({
      provider: args.provider,
      payload,
      secret: args.secret,
      timestamp: args.timestamp,
      webhookId: args.id,
    });
    const curl = buildCurlCommand({
      url: args.url || 'http://localhost:3000/webhooks',
      headers: result.headers,
      payload,
    });
    if (args.json) {
      console.log(JSON.stringify({ ...result, curl }, null, 2));
    } else if (args.curl) {
      console.log(curl);
    } else {
      console.log(`Provider:  ${result.provider}`);
      console.log(`Signature: ${result.signature}`);
      if (result.timestamp) console.log(`Timestamp: ${result.timestamp}`);
      console.log('Headers:');
      for (const [k, v] of Object.entries(result.headers)) {
        console.log(`  ${k}: ${v}`);
      }
    }
    process.exit(0);
  }

  if (cmd === 'verify') {
    const payload = loadPayload(args);
    const result = await verifyWebhook({
      provider: args.provider,
      payload,
      secret: args.secret,
      headers: args.headers,
      toleranceSeconds: args.tolerance !== undefined ? Number(args.tolerance) : undefined,
      nowSeconds: args.now !== undefined ? Number(args.now) : undefined,
    });
    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.valid) {
      console.log(`VALID (${result.provider}, matched=${result.matchedSignatureCount}${result.skewSeconds !== null ? `, skew=${result.skewSeconds}s` : ''})`);
    } else {
      console.error(`INVALID [${result.errorCode}]: ${result.reason}`);
    }
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'diff') {
    const before = loadJsonOrFile(args.before);
    const after = loadJsonOrFile(args.after);
    const result = diffPayloads(before, after);
    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`Compatible: ${result.compatible ? 'YES' : 'NO'} (${result.breakingCount} breaking, ${result.nonBreakingCount} non-breaking)`);
      for (const c of result.changes) {
        const tag = c.breaking ? '[BREAKING]' : '[info]    ';
        console.log(`  ${tag} ${c.kind.padEnd(14)} ${c.path}`);
      }
    }
    process.exit(result.compatible ? 0 : 1);
  }

  console.error(`Unknown command: ${cmd}\nRun "hooklab --help" for usage.`);
  process.exit(2);
}

main().catch((err) => {
  console.error(`Error${err.code ? ` [${err.code}]` : ''}: ${err.message}`);
  process.exit(2);
});
