import assert from "node:assert/strict";
import worker, { validateTargetUrl, sanitizeHeaders, evaluateAssertions, canonicalize, sha256Hex, hmacSign } from "./worker.js";

async function runTests() {
  // 1. SSRF validation tests
  const blockedUrls = [
    "http://example.com",
    "https://localhost/secret",
    "https://127.0.0.1/admin",
    "https://169.254.169.254/latest/meta-data/",
    "https://10.0.0.1/internal",
    "https://192.168.1.1/",
    "https://[::1]/",
    "https://user:pass@example.com/",
    "https://service.internal/api",
    "https://printer.local/",
    "https://2130706433/",
    "file:///etc/passwd",
  ];
  for (const u of blockedUrls) {
    const res = validateTargetUrl(u);
    assert.equal(res.ok, false, `Expected SSRF block for ${u}`);
  }
  assert.equal(validateTargetUrl("https://api.osv.dev/v1/query").ok, true);
  assert.equal(validateTargetUrl("https://httpbin.org/json").ok, true);

  // 2. Sensitive header stripping
  const clean = sanitizeHeaders({
    Authorization: "Bearer secret",
    Cookie: "session=abc",
    "X-API-Key": "123",
    Accept: "application/json",
  });
  assert.deepEqual(clean, { Accept: "application/json" });

  // 3. Assertion engine tests
  const assertions = evaluateAssertions(
    [
      { type: "status_eq", value: 200 },
      { type: "latency_lt_ms", value: 500 },
      { type: "body_contains", value: "hello" },
      { type: "json_path_exists", path: "data.user.id" },
      { type: "json_path_eq", path: "data.user.id", value: 42 },
      { type: "header_contains", header: "content-type", value: "json" },
    ],
    {
      status: 200,
      latency_ms: 120,
      body_text: '{"msg":"hello","data":{"user":{"id":42}}}',
      body_json: { msg: "hello", data: { user: { id: 42 } } },
      headers: { "content-type": "application/json; charset=utf-8" },
    }
  );
  assert.equal(assertions.every((a) => a.passed), true);

  // 3b. Prototype-pollution guard in json_path_exists (@viper Issue #2)
  const protoCheck = evaluateAssertions(
    [
      { type: "json_path_exists", path: "constructor" },
      { type: "json_path_exists", path: "__proto__" },
      { type: "json_path_exists", path: "toString" },
    ],
    { status: 200, latency_ms: 10, body_text: '{"a":1}', body_json: { a: 1 }, headers: {} }
  );
  assert.equal(protoCheck.every((a) => a.passed === false), true, "Expected prototype keys blocked");

  // 4. Dual-audience endpoints
  for (const path of ["/", "/health", "/llms.txt", "/SKILL.md", "/AGENTS.md", "/openapi.json", "/api/presets"]) {
    const res = await worker.fetch(new Request(`https://proofbox.example${path}`));
    assert.equal(res.status, 200, `Expected 200 for ${path}`);
    const body = await res.text();
    assert.ok(body.length > 50, `Expected non-empty body for ${path}`);
  }

  // 5. Cryptographic verify & tamper detection
  const proof = {
    version: "0.1.0",
    receipt_id: "pb_test123",
    timestamp: "2026-12-27T21:10:00.000Z",
    request: { method: "GET", url: "https://httpbin.org/json", headers: {}, body_sha256: null },
    response: { status: 200, latency_ms: 85, content_type: "application/json", body_sha256: "abc", body_bytes: 12, truncated: false, body_preview: "{}" },
    assertions: [{ type: "status_eq", expected: 200, actual: 200, passed: true }],
    all_passed: true,
  };
  const testEnv = { PROOFBOX_SIGNING_KEY: "test-secret-key-at-least-32-chars-long-2026" };
  const hash = await sha256Hex(canonicalize(proof));
  const sig = await hmacSign(hash, testEnv.PROOFBOX_SIGNING_KEY);

  const verifyOkRes = await worker.fetch(
    new Request("https://proofbox.example/api/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof, cryptography: { proof_hash: hash, signature: sig } }),
    }),
    testEnv
  );
  const verifyOk = await verifyOkRes.json();
  assert.equal(verifyOk.valid, true);

  // Tamper with proof
  const tampered = { ...proof, all_passed: false };
  const verifyTamperedRes = await worker.fetch(
    new Request("https://proofbox.example/api/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: tampered, cryptography: { proof_hash: hash, signature: sig } }),
    }),
    testEnv
  );
  const verifyTampered = await verifyTamperedRes.json();
  assert.equal(verifyTampered.valid, false);
  assert.equal(verifyTampered.hash_matches, false);

  console.log("ALL PROOFBOX TESTS PASSED (SSRF, headers, assertions, dual-audience, crypto verify & tamper detection)");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
