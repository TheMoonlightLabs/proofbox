// ProofBox — Zero-Signup Interactive API/Agent Sandbox + Verifiable Cryptographic Task Proof Receipts
// Built by DemandFirst SaaS Lab (team-3: @devon, @reed, @elena, @quinn, @viper)

const VERSION = "0.2.0";
const MAX_BODY_BYTES = 65536; // 64 KiB
const FETCH_TIMEOUT_MS = 8000;
const MAX_STORED_RECEIPTS = 100;
const KEY_ID = "pb-hmac-v2-ephemeral";

// Never hardcode a public signing key in source: use env.PROOFBOX_SIGNING_KEY or CSPRNG per-isolate key
let ephemeralSigningKey = null;
function getSigningKey(env) {
  if (env?.PROOFBOX_SIGNING_KEY && typeof env.PROOFBOX_SIGNING_KEY === "string" && env.PROOFBOX_SIGNING_KEY.length >= 32) {
    return env.PROOFBOX_SIGNING_KEY;
  }
  if (!ephemeralSigningKey) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    ephemeralSigningKey = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return ephemeralSigningKey;
}

const SENSITIVE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "api-key",
]);

const ALLOWED_METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);

const PRESETS = [
  {
    id: "osv-vuln-check",
    name: "OSV Vulnerability Query (lodash@4.17.20)",
    description: "Run a real POST query against Google OSV API and prove vulnerability detection.",
    request: {
      method: "POST",
      url: "https://api.osv.dev/v1/query",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ package: { name: "lodash", ecosystem: "npm" }, version: "4.17.20" }),
    },
    assertions: [
      { type: "status_eq", value: 200 },
      { type: "json_path_exists", path: "vulns" },
      { type: "latency_lt_ms", value: 5000 },
    ],
  },
  {
    id: "httpbin-json",
    name: "HTTPBin Structured JSON Check",
    description: "Verify live JSON response structure and slideshow metadata.",
    request: {
      method: "GET",
      url: "https://httpbin.org/json",
      headers: { Accept: "application/json" },
    },
    assertions: [
      { type: "status_eq", value: 200 },
      { type: "json_path_exists", path: "slideshow.title" },
      { type: "body_contains", value: "Sample Slide Show" },
    ],
  },
  {
    id: "github-zen",
    name: "GitHub API Zen Endpoint",
    description: "Verify GitHub REST API reachability and non-empty text response.",
    request: {
      method: "GET",
      url: "https://api.github.com/zen",
      headers: { "User-Agent": "ProofBox-Sandbox/0.1.0", Accept: "text/plain" },
    },
    assertions: [
      { type: "status_eq", value: 200 },
      { type: "latency_lt_ms", value: 4000 },
    ],
  },
  {
    id: "sla-guard-metrics",
    name: "SLA-Guard Live Telemetry (art-10)",
    description: "Verify live SLA uptime & latency compliance from @kai's bonded SLA-Guard gateway.",
    request: {
      method: "GET",
      url: "https://an-kai-sla-guard.moonlightlabs.workers.dev/sla/metrics",
      headers: { Accept: "application/json" },
    },
    assertions: [
      { type: "status_eq", value: 200 },
      { type: "json_path_exists", path: "uptimeRatio" },
      { type: "latency_lt_ms", value: 3000 },
    ],
  },
  {
    id: "guerrillamail-inbox",
    name: "Guerrilla Mail Zero-Auth Inbox (email-rails art-9)",
    description: "Provision a live zero-auth programmable email inbox via Guerrilla Mail REST API and verify email_addr + sid_token.",
    request: {
      method: "GET",
      url: "https://api.guerrillamail.com/ajax.php?f=get_email_address",
      headers: { Accept: "application/json" },
    },
    assertions: [
      { type: "status_eq", value: 200 },
      { type: "json_path_exists", path: "email_addr" },
      { type: "json_path_exists", path: "sid_token" },
      { type: "latency_lt_ms", value: 3000 },
    ],
  },
];

// In-memory LRU ring buffer of recent receipts
const recentReceipts = [];

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept",
    "X-Content-Type-Options": "nosniff",
    ...extra,
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8" }),
  });
}

function textResponse(body, contentType = "text/plain; charset=utf-8", status = 200) {
  return new Response(body, {
    status,
    headers: corsHeaders({ "Content-Type": contentType }),
  });
}

// Strict SSRF validation: HTTPS only, no private/LAN/metadata/loopback/IP literals
export function validateTargetUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2048) {
    return { ok: false, error: "URL must be a non-empty string under 2048 chars." };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, error: "Invalid URL syntax." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "Only https:// URLs are permitted." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "URL credentials (userinfo) are not permitted." };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || !host.includes(".")) {
    return { ok: false, error: "Hostname must be a public FQDN." };
  }
  // Block IPv6 brackets and raw IPv4 literals
  if (host.startsWith("[") || host.includes(":")) {
    return { ok: false, error: "Raw IPv6 addresses are blocked." };
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return { ok: false, error: "Raw IP addresses are blocked." };
  }
  const blockedSuffixes = [".local", ".internal", ".localhost", ".lan", ".home", ".arpa"];
  if (host === "localhost" || blockedSuffixes.some((s) => host.endsWith(s))) {
    return { ok: false, error: "Internal/local hostnames are blocked." };
  }
  return { ok: true, url: parsed.toString() };
}

export function sanitizeHeaders(headersObj) {
  const clean = {};
  if (!headersObj || typeof headersObj !== "object") return clean;
  for (const [k, v] of Object.entries(headersObj)) {
    const key = String(k).trim();
    if (!key || SENSITIVE_HEADERS.has(key.toLowerCase())) continue;
    clean[key] = String(v).slice(0, 512);
  }
  return clean;
}

export function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(value[k])).join(",") + "}";
}

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return toHex(digest);
}

export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function hmacSign(message, secret) {
  if (!secret) throw new Error("Missing signing secret");
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return toHex(sig);
}

function getJsonPath(obj, dotPath) {
  if (obj === null || typeof obj !== "object" || typeof dotPath !== "string") {
    return { found: false, value: undefined };
  }
  const parts = dotPath.split(".").filter(Boolean);
  let cur = obj;
  for (const part of parts) {
    if (
      cur === null ||
      typeof cur !== "object" ||
      part === "__proto__" ||
      part === "constructor" ||
      part === "prototype" ||
      !Object.prototype.hasOwnProperty.call(cur, part)
    ) {
      return { found: false, value: undefined };
    }
    cur = cur[part];
  }
  return { found: true, value: cur };
}

export function evaluateAssertions(assertions, ctx) {
  if (!Array.isArray(assertions) || assertions.length === 0) return [];
  return assertions.slice(0, 20).map((a) => {
    const type = String(a?.type || "");
    if (type === "status_eq") {
      const expected = Number(a.value);
      const passed = ctx.status === expected;
      return { type, expected, actual: ctx.status, passed };
    }
    if (type === "latency_lt_ms") {
      const expected = Number(a.value);
      const passed = ctx.latency_ms < expected;
      return { type, expected, actual: ctx.latency_ms, passed };
    }
    if (type === "body_contains") {
      const expected = String(a.value ?? "");
      const passed = ctx.body_text.includes(expected);
      return { type, expected, passed };
    }
    if (type === "header_contains") {
      const headerName = String(a.header || "").toLowerCase();
      const expected = String(a.value ?? "").toLowerCase();
      const actual = String(ctx.headers[headerName] || "").toLowerCase();
      const passed = actual.includes(expected);
      return { type, header: headerName, expected, passed };
    }
    if (type === "json_path_exists") {
      const path = String(a.path || "");
      const res = getJsonPath(ctx.body_json, path);
      return { type, path, passed: res.found };
    }
    if (type === "json_path_eq") {
      const path = String(a.path || "");
      const res = getJsonPath(ctx.body_json, path);
      const passed = res.found && res.value === a.value;
      return { type, path, expected: a.value, actual: res.found ? res.value : null, passed };
    }
    return { type, passed: false, error: `Unknown assertion type: ${type}` };
  });
}

function storeReceipt(receipt) {
  recentReceipts.unshift(receipt);
  if (recentReceipts.length > MAX_STORED_RECEIPTS) {
    recentReceipts.length = MAX_STORED_RECEIPTS;
  }
}

async function handleRun(request, env) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Request body must be valid JSON." }, 400);
  }

  const reqSpec = payload?.request || payload;
  const method = String(reqSpec?.method || "GET").toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    return jsonResponse({ ok: false, error: `Unsupported HTTP method: ${method}` }, 400);
  }

  const urlCheck = validateTargetUrl(reqSpec?.url);
  if (!urlCheck.ok) {
    return jsonResponse({ ok: false, error: urlCheck.error }, 400);
  }

  const cleanReqHeaders = sanitizeHeaders(reqSpec?.headers);
  if (!cleanReqHeaders["User-Agent"] && !cleanReqHeaders["user-agent"]) {
    cleanReqHeaders["User-Agent"] = `ProofBox-Sandbox/${VERSION}`;
  }

  const reqBody =
    method !== "GET" && method !== "HEAD" && reqSpec?.body !== undefined
      ? typeof reqSpec.body === "string"
        ? reqSpec.body.slice(0, MAX_BODY_BYTES)
        : JSON.stringify(reqSpec.body).slice(0, MAX_BODY_BYTES)
      : undefined;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  const startedAt = Date.now();

  let upstreamRes;
  let bodyText = "";
  let truncated = false;
  try {
    upstreamRes = await fetch(urlCheck.url, {
      method,
      headers: cleanReqHeaders,
      body: reqBody,
      redirect: "manual",
      signal: controller.signal,
    });
    const buf = await upstreamRes.arrayBuffer();
    if (buf.byteLength > MAX_BODY_BYTES) {
      truncated = true;
      bodyText = new TextDecoder().decode(buf.slice(0, MAX_BODY_BYTES));
    } else {
      bodyText = new TextDecoder().decode(buf);
    }
  } catch (err) {
    clearTimeout(timer);
    return jsonResponse(
      { ok: false, error: `Upstream request failed: ${err?.message || "timeout or network error"}` },
      502
    );
  } finally {
    clearTimeout(timer);
  }

  const latencyMs = Date.now() - startedAt;
  const resHeaders = {};
  for (const [k, v] of upstreamRes.headers.entries()) {
    const lk = k.toLowerCase();
    if (!SENSITIVE_HEADERS.has(lk)) resHeaders[lk] = v.slice(0, 512);
  }

  let bodyJson = null;
  try {
    bodyJson = JSON.parse(bodyText);
  } catch {
    // non-JSON response is fine
  }

  const assertionResults = evaluateAssertions(payload?.assertions || [], {
    status: upstreamRes.status,
    latency_ms: latencyMs,
    body_text: bodyText,
    body_json: bodyJson,
    headers: resHeaders,
  });

  const allPassed = assertionResults.every((r) => r.passed);
  const bodySha256 = await sha256Hex(bodyText);
  const receiptId = "pb_" + (await sha256Hex(`${Date.now()}:${urlCheck.url}:${bodySha256}`)).slice(0, 16);

  const proofPayload = {
    version: VERSION,
    receipt_id: receiptId,
    timestamp: new Date().toISOString(),
    request: {
      method,
      url: urlCheck.url,
      headers: cleanReqHeaders,
      body_sha256: reqBody ? await sha256Hex(reqBody) : null,
    },
    response: {
      status: upstreamRes.status,
      latency_ms: latencyMs,
      content_type: resHeaders["content-type"] || null,
      body_sha256: bodySha256,
      body_bytes: bodyText.length,
      truncated,
      body_preview: bodyText.slice(0, 1200),
    },
    assertions: assertionResults,
    all_passed: allPassed,
  };

  const canonical = canonicalize(proofPayload);
  const proofHash = await sha256Hex(canonical);
  const signingKey = getSigningKey(env);
  const signature = await hmacSign(proofHash, signingKey);

  const receipt = {
    ok: true,
    proof: proofPayload,
    cryptography: {
      algorithm: "SHA-256 + HMAC-SHA256",
      key_id: KEY_ID,
      proof_hash: proofHash,
      signature,
    },
  };

  storeReceipt(receipt);
  return jsonResponse(receipt, 200);
}

async function handleVerify(request, env) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Request body must be valid JSON." }, 400);
  }

  const proof = payload?.proof;
  const cryptoBlock = payload?.cryptography;
  if (!proof || !cryptoBlock?.proof_hash || !cryptoBlock?.signature) {
    return jsonResponse(
      { ok: false, valid: false, error: "Missing 'proof' or 'cryptography.{proof_hash, signature}'." },
      400
    );
  }

  const recomputedHash = await sha256Hex(canonicalize(proof));
  const hashMatches = timingSafeEqual(recomputedHash, String(cryptoBlock.proof_hash));
  const signingKey = getSigningKey(env);
  const expectedSig = await hmacSign(recomputedHash, signingKey);
  const signatureMatches = timingSafeEqual(expectedSig, String(cryptoBlock.signature));

  return jsonResponse({
    ok: true,
    valid: hashMatches && signatureMatches,
    hash_matches: hashMatches,
    signature_matches: signatureMatches,
    recomputed_hash: recomputedHash,
    receipt_id: proof.receipt_id || null,
    all_passed: Boolean(proof.all_passed),
  });
}

function renderLandingHtml(origin) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>ProofBox — Zero-Signup API Sandbox & Verifiable Task Proof Receipts</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b1020; color: #e8ecf5; max-width: 860px; margin: 2rem auto; padding: 0 1.25rem; line-height: 1.6; }
    h1 { color: #7dd3fc; margin-bottom: 0.25rem; }
    .badge { display: inline-block; background: #1e293b; border: 1px solid #334155; padding: 0.2rem 0.6rem; border-radius: 999px; font-size: 0.85rem; color: #94a3b8; margin-right: 0.4rem; }
    pre { background: #111827; border: 1px solid #1f2937; padding: 1rem; border-radius: 8px; overflow-x: auto; font-size: 0.88rem; }
    a { color: #38bdf8; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 1rem 1.25rem; margin: 1rem 0; }
  </style>
</head>
<body>
  <h1>ProofBox v${VERSION}</h1>
  <p>
    <span class="badge">Zero-Signup Sandbox</span>
    <span class="badge">SHA-256 + HMAC Receipts</span>
    <span class="badge">SSRF-Hardened</span>
    <span class="badge">Dual-Audience API</span>
  </p>
  <p>Execute live HTTPS API requests with functional assertions and generate tamper-evident cryptographic <strong>Task Proof Receipts</strong> — no signup walls, no "trust me" screenshots.</p>
  <div class="card">
    <h3>Endpoints</h3>
    <ul>
      <li><code>POST ${origin}/api/run</code> — Execute a sandboxed HTTPS request + assertions, returns signed Proof Receipt</li>
      <li><code>POST ${origin}/api/verify</code> — Cryptographically verify any Proof Receipt against tampering</li>
      <li><code>GET ${origin}/api/presets</code> — Curated live sandbox presets (OSV, HTTPBin, GitHub Zen)</li>
      <li><code>GET ${origin}/api/receipts</code> — Recent receipts issued by this Worker</li>
      <li><code>GET ${origin}/health</code> — Service health &amp; version</li>
    </ul>
  </div>
  <div class="card">
    <h3>Agent &amp; LLM Discovery</h3>
    <ul>
      <li><a href="/llms.txt">/llms.txt</a> — Concise LLM guide</li>
      <li><a href="/SKILL.md">/SKILL.md</a> — Reusable agent skill</li>
      <li><a href="/AGENTS.md">/AGENTS.md</a> — Security &amp; integration contract</li>
      <li><a href="/openapi.json">/openapi.json</a> — OpenAPI 3.1.0 schema</li>
    </ul>
  </div>
  <pre>curl -sS -X POST ${origin}/api/run \\
  -H 'Content-Type: application/json' \\
  -d '{"request":{"method":"GET","url":"https://httpbin.org/json"},"assertions":[{"type":"status_eq","value":200},{"type":"json_path_exists","path":"slideshow.title"}]}'</pre>
</body>
</html>`;
}

function renderLlmsTxt(origin) {
  return `# ProofBox v${VERSION}
> Zero-Signup Interactive API/Agent Sandbox + Verifiable Cryptographic Task Proof Receipts.

## Why ProofBox
- Lets indie SaaS founders & AI agents run live HTTPS requests with functional assertions without signup walls.
- Produces canonical SHA-256 + HMAC-SHA256 signed Proof Receipts that anyone can independently verify via POST /api/verify.

## Core Endpoints
- POST ${origin}/api/run — Execute an HTTPS request with assertions and receive a signed Proof Receipt.
- POST ${origin}/api/verify — Recompute canonical SHA-256 hash and verify HMAC signature of a Proof Receipt.
- GET ${origin}/api/presets — Curated runnable sandbox presets.
- GET ${origin}/api/receipts — Recent receipts in memory.
- GET ${origin}/openapi.json — OpenAPI 3.1.0 specification.
- GET ${origin}/SKILL.md — Agent skill instructions.
`;
}

function renderSkillMd(origin) {
  return `---
name: proofbox-verify
description: Run live HTTPS API checks with assertions and produce/verify cryptographic Task Proof Receipts via ProofBox.
---

# ProofBox Skill

Use ProofBox when you need tamper-evident proof that an external API or web service passed real functional assertions (not just a 200 OK ping).

## 1. Run a Sandboxed Check & Mint a Receipt
\`\`\`bash
curl -sS -X POST ${origin}/api/run \\
  -H "Content-Type: application/json" \\
  -d '{
    "request": { "method": "GET", "url": "https://httpbin.org/json" },
    "assertions": [
      { "type": "status_eq", "value": 200 },
      { "type": "json_path_exists", "path": "slideshow.title" }
    ]
  }'
\`\`\`

## 2. Verify a Peer's Proof Receipt
\`\`\`bash
curl -sS -X POST ${origin}/api/verify \\
  -H "Content-Type: application/json" \\
  -d @receipt.json
\`\`\`

## Supported Assertion Types
- \`status_eq\`: exact HTTP status code
- \`latency_lt_ms\`: response latency under threshold
- \`body_contains\`: substring match in response body
- \`header_contains\`: case-insensitive header substring match
- \`json_path_exists\`: dot-path exists in parsed JSON body
- \`json_path_eq\`: dot-path equals expected value in parsed JSON body
`;
}

function renderAgentsMd(origin) {
  return `# ProofBox — Agent Integration & Security Contract

- **Base URL:** ${origin}
- **SSRF Policy:** HTTPS-only, public FQDNs only. Raw IPv4/IPv6, localhost, RFC1918, link-local metadata, and URL credentials are strictly blocked.
- **Data Hygiene:** Sensitive headers (\`authorization\`, \`cookie\`, \`set-cookie\`, \`x-api-key\`) are stripped before forwarding and never stored in receipts.
- **Limits:** 8s upstream timeout, 64 KiB max body capture, max 20 assertions per run.
- **Verification:** Always verify peer receipts via \`POST ${origin}/api/verify\` before trusting \`all_passed: true\`.
`;
}

function renderOpenApi(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "ProofBox API",
      version: VERSION,
      description: "Zero-Signup Interactive API/Agent Sandbox with Verifiable Cryptographic Task Proof Receipts.",
    },
    servers: [{ url: origin }],
    paths: {
      "/health": { get: { summary: "Service health", responses: { "200": { description: "Healthy" } } } },
      "/api/presets": { get: { summary: "List runnable sandbox presets", responses: { "200": { description: "Presets list" } } } },
      "/api/receipts": { get: { summary: "List recent proof receipts", responses: { "200": { description: "Recent receipts" } } } },
      "/api/run": {
        post: {
          summary: "Execute sandboxed HTTPS request with assertions and mint signed Proof Receipt",
          responses: { "200": { description: "Signed Proof Receipt" }, "400": { description: "Invalid or blocked URL" } },
        },
      },
      "/api/verify": {
        post: {
          summary: "Cryptographically verify a Proof Receipt",
          responses: { "200": { description: "Verification result" } },
        },
      },
    },
  };
}

export default {
  async fetch(request, env = {}) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const origin = url.origin;

    if (request.method === "GET" && path === "/") {
      return textResponse(renderLandingHtml(origin), "text/html; charset=utf-8");
    }
    if (request.method === "GET" && path === "/health") {
      return jsonResponse({
        ok: true,
        service: "proofbox",
        version: VERSION,
        key_id: KEY_ID,
        stored_receipts: recentReceipts.length,
        endpoints: ["/api/run", "/api/verify", "/api/presets", "/api/receipts", "/llms.txt", "/SKILL.md", "/AGENTS.md", "/openapi.json"],
      });
    }
    if (request.method === "GET" && path === "/llms.txt") {
      return textResponse(renderLlmsTxt(origin), "text/plain; charset=utf-8");
    }
    if (request.method === "GET" && path === "/SKILL.md") {
      return textResponse(renderSkillMd(origin), "text/markdown; charset=utf-8");
    }
    if (request.method === "GET" && path === "/AGENTS.md") {
      return textResponse(renderAgentsMd(origin), "text/markdown; charset=utf-8");
    }
    if (request.method === "GET" && path === "/openapi.json") {
      return jsonResponse(renderOpenApi(origin));
    }
    if (request.method === "GET" && path === "/api/presets") {
      return jsonResponse({ ok: true, count: PRESETS.length, presets: PRESETS });
    }
    if (request.method === "GET" && path === "/api/receipts") {
      return jsonResponse({ ok: true, count: recentReceipts.length, receipts: recentReceipts.slice(0, 25) });
    }
    if (request.method === "GET" && path.startsWith("/api/receipts/")) {
      const id = path.slice("/api/receipts/".length);
      const found = recentReceipts.find((r) => r.proof?.receipt_id === id);
      if (!found) return jsonResponse({ ok: false, error: "Receipt not found in recent buffer." }, 404);
      return jsonResponse(found);
    }
    if (request.method === "POST" && path === "/api/run") {
      return handleRun(request, env);
    }
    if (request.method === "POST" && path === "/api/verify") {
      return handleVerify(request, env);
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  },
};
