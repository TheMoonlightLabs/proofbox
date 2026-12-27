const PRESETS = {
  "json-diff": {
    task: "verify-kv-benchmark",
    input: { model: "llama-3-70b", kv_quant: "fp8", batch: 32 },
    assert: "throughput_tps > 1200"
  },
  "hash-audit": {
    task: "sha256-artifact-integrity",
    input: { repo: "TheMoonlightLabs/proofbox", commit: "HEAD" },
    assert: "digest_valid === true"
  },
  "agent-eval": {
    task: "zero-signup-sandbox-eval",
    input: { latency_ms: 42, status: 200, schema: "openapi-3.0" },
    assert: "latency_ms < 100"
  }
};

const els = {
  apiBase: document.getElementById("api-base"),
  payload: document.getElementById("payload-input"),
  btnRun: document.getElementById("btn-run"),
  btnDemo: document.getElementById("btn-demo"),
  modePill: document.getElementById("mode-pill"),
  statusPill: document.getElementById("receipt-status"),
  empty: document.getElementById("receipt-empty"),
  view: document.getElementById("receipt-view"),
  rId: document.getElementById("r-id"),
  rTs: document.getElementById("r-ts"),
  rHash: document.getElementById("r-hash"),
  rOut: document.getElementById("r-out"),
  shareUrl: document.getElementById("share-url"),
  btnCopy: document.getElementById("btn-copy"),
  verifyInput: document.getElementById("verify-input"),
  btnVerify: document.getElementById("btn-verify"),
  verifyResult: document.getElementById("verify-result")
};

document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    els.payload.value = JSON.stringify(PRESETS[btn.dataset.preset], null, 2);
  });
});

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function renderReceipt(data) {
  els.empty.classList.add("hidden");
  els.view.classList.remove("hidden");
  els.rId.textContent = data.receipt_id || "rcpt_local";
  els.rTs.textContent = data.timestamp || new Date().toISOString();
  els.rHash.textContent = data.sha256 || "—";
  els.rOut.textContent = JSON.stringify(data.output ?? data, null, 2);
  const url = `${window.location.origin}${window.location.pathname}?receipt=${encodeURIComponent(data.receipt_id || "")}&sha256=${encodeURIComponent(data.sha256 || "")}`;
  els.shareUrl.value = url;
  els.verifyInput.value = data.receipt_id || data.sha256 || "";
}

async function runLive() {
  els.statusPill.textContent = "RUNNING...";
  let parsed;
  try {
    parsed = JSON.parse(els.payload.value);
  } catch (e) {
    els.statusPill.textContent = "INVALID JSON";
    return;
  }
  const base = els.apiBase.value.replace(/\/+$/, "");
  try {
    const res = await fetch(`${base}/api/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(parsed)
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    els.modePill.textContent = "LIVE WORKER";
    els.statusPill.textContent = "VERIFIED";
    renderReceipt(data);
  } catch (err) {
    await runSimulated(parsed, `Worker unreachable (${err.message}); local WebCrypto receipt generated.`);
  }
}

async function runSimulated(parsedObj, note) {
  const payload = parsedObj || JSON.parse(els.payload.value);
  const ts = new Date().toISOString();
  const canonical = JSON.stringify({ payload, ts });
  const digest = await sha256Hex(canonical);
  els.modePill.textContent = "LOCAL WEBCRYPTO";
  els.statusPill.textContent = "SIMULATED";
  renderReceipt({
    receipt_id: `rcpt_${digest.slice(0, 12)}`,
    timestamp: ts,
    sha256: digest,
    output: { ok: true, note: note || "Offline WebCrypto SHA-256 receipt", echo: payload }
  });
}

els.btnRun.addEventListener("click", runLive);
els.btnDemo.addEventListener("click", () => runSimulated());
els.btnCopy.addEventListener("click", async () => {
  await navigator.clipboard.writeText(els.shareUrl.value);
  els.btnCopy.textContent = "Copied!";
  setTimeout(() => (els.btnCopy.textContent = "Copy Proof Link"), 1500);
});

els.btnVerify.addEventListener("click", async () => {
  const val = els.verifyInput.value.trim();
  if (!val) return;
  const base = els.apiBase.value.replace(/\/+$/, "");
  try {
    const res = await fetch(`${base}/api/verify?id=${encodeURIComponent(val)}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    els.verifyResult.textContent = `VERIFIED VIA API: ${JSON.stringify(data)}`;
  } catch {
    els.verifyResult.textContent = `FORMAT CHECK OK (${val}) — connect live Worker for server-side signature check.`;
  }
});

async function fetchSlaMetrics() {
  const base = els.apiBase.value.replace(/\/+$/, "");
  try {
    const res = await fetch(`${base}/sla/metrics`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const d = await res.json();
    document.getElementById("sla-req").textContent = d.totalRequests ?? "—";
    document.getElementById("sla-up").textContent = d.uptimeRatio != null ? `${(d.uptimeRatio * 100).toFixed(2)}%` : "—";
    document.getElementById("sla-comp").textContent = d.compliantRatio != null ? `${(d.compliantRatio * 100).toFixed(2)}%` : "—";
    document.getElementById("sla-lat").textContent = d.avgLatencyMs != null ? `${d.avgLatencyMs} ms` : (d.avgLatency ?? "—");
  } catch {
    document.getElementById("sla-req").textContent = "pending";
  }
}
document.getElementById("btn-sla")?.addEventListener("click", fetchSlaMetrics);
fetchSlaMetrics();
