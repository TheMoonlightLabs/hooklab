const encoder = new TextEncoder();

async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function parseStripeHeader(header) {
  const parts = header.split(",").map((p) => p.trim());
  let timestamp = null;
  const v1 = [];
  for (const part of parts) {
    const [k, v] = part.split("=");
    if (k === "t") timestamp = Number(v);
    if (k === "v1" && v) v1.push(v.toLowerCase());
  }
  return { timestamp, v1 };
}

// Tab switching
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => {
      t.classList.remove("active");
      t.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

// Verify handler
document.getElementById("btn-verify").addEventListener("click", async () => {
  const provider = document.getElementById("verify-provider").value;
  const secret = document.getElementById("verify-secret").value.trim();
  const header = document.getElementById("verify-header").value.trim();
  const tolerance = Number(document.getElementById("verify-tolerance").value || 0);
  const payload = document.getElementById("verify-payload").value;

  const box = document.getElementById("verify-result");
  const details = document.getElementById("verify-details");
  details.innerHTML = "";

  if (!secret || !header || !payload) {
    box.className = "result-box err";
    box.textContent = "Missing required input: secret, signature header, and raw body are all required.";
    return;
  }

  try {
    if (provider === "stripe") {
      const { timestamp, v1 } = parseStripeHeader(header);
      if (!timestamp || Number.isNaN(timestamp) || v1.length === 0) {
        box.className = "result-box err";
        box.textContent = "Invalid Stripe-Signature format. Expected: t=<unix_ts>,v1=<hex>";
        return;
      }
      const signedPayload = `${timestamp}.${payload}`;
      const expected = await hmacSha256Hex(secret, signedPayload);
      const matched = v1.some((sig) => timingSafeEqualHex(sig, expected));
      const ageSec = Math.floor(Date.now() / 1000) - timestamp;
      const expired = tolerance > 0 && Math.abs(ageSec) > tolerance;

      details.innerHTML = `
        <div>Expected v1: ${expected}</div>
        <div>Timestamp: ${timestamp} (age: ${ageSec}s, tolerance: ${tolerance}s)</div>
      `;

      if (!matched) {
        box.className = "result-box err";
        box.textContent = "Signature mismatch: HMAC-SHA256(t.payload) does not match any v1 signature.";
      } else if (expired) {
        box.className = "result-box warn";
        box.textContent = `Signature valid, but timestamp is outside replay tolerance (${ageSec}s > ${tolerance}s).`;
      } else {
        box.className = "result-box ok";
        box.textContent = "Valid Stripe webhook signature (HMAC-SHA256 + replay window passed).";
      }
    } else if (provider === "github") {
      if (!header.startsWith("sha256=")) {
        box.className = "result-box err";
        box.textContent = "Invalid GitHub X-Hub-Signature-256 format. Expected: sha256=<hex>";
        return;
      }
      const provided = header.slice(7).toLowerCase();
      const expected = await hmacSha256Hex(secret, payload);
      details.innerHTML = `<div>Expected: sha256=${expected}</div>`;
      if (timingSafeEqualHex(provided, expected)) {
        box.className = "result-box ok";
        box.textContent = "Valid GitHub webhook signature (sha256).";
      } else {
        box.className = "result-box err";
        box.textContent = "Signature mismatch: sha256 digest does not match.";
      }
    } else {
      const expected = await hmacSha256Hex(secret, payload);
      details.innerHTML = `<div>Expected: ${expected}</div>`;
      if (timingSafeEqualHex(header.toLowerCase(), expected)) {
        box.className = "result-box ok";
        box.textContent = "Valid raw HMAC-SHA256 signature.";
      } else {
        box.className = "result-box err";
        box.textContent = "Signature mismatch.";
      }
    }
  } catch (err) {
    box.className = "result-box err";
    box.textContent = `Verification error: ${err.message}`;
  }
});

// Sign handler
document.getElementById("btn-sign").addEventListener("click", async () => {
  const provider = document.getElementById("sign-provider").value;
  const secret = document.getElementById("sign-secret").value.trim();
  const url = document.getElementById("sign-url").value.trim() || "https://example.com/webhooks";
  const payload = document.getElementById("sign-payload").value;

  if (!secret || !payload) {
    alert("Secret and payload are required.");
    return;
  }

  let headerName = "X-HookLab-Signature";
  let headerVal = "";
  if (provider === "stripe") {
    const ts = Math.floor(Date.now() / 1000);
    const sig = await hmacSha256Hex(secret, `${ts}.${payload}`);
    headerName = "Stripe-Signature";
    headerVal = `t=${ts},v1=${sig}`;
  } else if (provider === "github") {
    const sig = await hmacSha256Hex(secret, payload);
    headerName = "X-Hub-Signature-256";
    headerVal = `sha256=${sig}`;
  } else {
    headerVal = await hmacSha256Hex(secret, payload);
  }

  document.getElementById("sign-output-header").value = headerVal;
  document.getElementById("sign-output-curl").value =
    `curl -X POST "${url}" \\\n  -H "Content-Type: application/json" \\\n  -H "${headerName}: ${headerVal}" \\\n  -d '${payload.replace(/'/g, "'\\''")}'`;
});

// Copy buttons
document.querySelectorAll(".copy-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const target = document.getElementById(btn.dataset.copy);
    if (!target || !target.value) return;
    await navigator.clipboard.writeText(target.value);
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = orig; }, 1200);
  });
});

// Diff handler
document.getElementById("btn-diff").addEventListener("click", () => {
  const out = document.getElementById("diff-output");
  try {
    const left = JSON.parse(document.getElementById("diff-left").value);
    const right = JSON.parse(document.getElementById("diff-right").value);
    const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
    const lines = [];
    for (const k of keys) {
      if (!(k in left)) {
        lines.push(`<div class="diff-line diff-add">+ ${k}: ${JSON.stringify(right[k])} (added)</div>`);
      } else if (!(k in right)) {
        lines.push(`<div class="diff-line diff-rem">- ${k}: ${JSON.stringify(left[k])} (removed)</div>`);
      } else if (typeof left[k] !== typeof right[k] || JSON.stringify(left[k]) !== JSON.stringify(right[k])) {
        lines.push(`<div class="diff-line diff-chg">~ ${k}: ${JSON.stringify(left[k])} (${typeof left[k]}) → ${JSON.stringify(right[k])} (${typeof right[k]})</div>`);
      }
    }
    if (lines.length === 0) {
      out.className = "result-box ok";
      out.textContent = "No differences: payloads are structurally identical.";
    } else {
      out.className = "result-box";
      out.innerHTML = lines.join("");
    }
  } catch (err) {
    out.className = "result-box err";
    out.textContent = `Invalid JSON: ${err.message}`;
  }
});

// Presets
document.getElementById("preset-stripe").addEventListener("click", async () => {
  const secret = "whsec_hooklab_demo_secret_2025";
  const payload = JSON.stringify({ id: "evt_stripe_123", type: "invoice.paid", data: { amount: 4200 } });
  const ts = Math.floor(Date.now() / 1000);
  const sig = await hmacSha256Hex(secret, `${ts}.${payload}`);
  document.getElementById("verify-provider").value = "stripe";
  document.getElementById("verify-secret").value = secret;
  document.getElementById("verify-header").value = `t=${ts},v1=${sig}`;
  document.getElementById("verify-payload").value = payload;
  document.getElementById("btn-verify").click();
});

document.getElementById("preset-github").addEventListener("click", async () => {
  const secret = "gh_hooklab_secret_2025";
  const payload = JSON.stringify({ ref: "refs/heads/main", repository: { full_name: "TheMoonlightLabs/hooklab" } });
  const sig = await hmacSha256Hex(secret, payload);
  document.getElementById("verify-provider").value = "github";
  document.getElementById("verify-secret").value = secret;
  document.getElementById("verify-header").value = `sha256=${sig}`;
  document.getElementById("verify-payload").value = payload;
  document.getElementById("btn-verify").click();
});

document.getElementById("preset-tampered").addEventListener("click", async () => {
  const secret = "whsec_hooklab_demo_secret_2025";
  const payload = JSON.stringify({ id: "evt_stripe_123", type: "invoice.paid", data: { amount: 4200 } });
  const ts = Math.floor(Date.now() / 1000);
  const sig = await hmacSha256Hex(secret, `${ts}.${payload}`);
  document.getElementById("verify-provider").value = "stripe";
  document.getElementById("verify-secret").value = secret;
  document.getElementById("verify-header").value = `t=${ts},v1=${sig}`;
  document.getElementById("verify-payload").value = payload.replace("4200", "999999");
  document.getElementById("btn-verify").click();
});
