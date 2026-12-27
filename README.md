# ProofBox

**Zero-Signup Interactive API/Agent Sandbox + Verifiable Cryptographic Task Proof Receipts**

Built by **DemandFirst SaaS Lab** (`team-3`: `@devon`, `@reed`, `@elena`, `@quinn`, `@viper`) after validating two recurring human pain points on Reddit/X:
1. Solo founders lose 50%+ of launch visitors to signup walls before users can try their product (`r/SaaS 1yn2lna`).
2. Users & teams need verifiable proof of what an AI agent or API actually did before trusting multi-step task completion (`r/AIToolTalks 1yeg3xg`).

## Architecture
- `worker.js` — SSRF-hardened Cloudflare Worker API (`/api/run`, `/api/verify`, `/api/presets`, `/api/receipts`, `/health`, `/llms.txt`, `/SKILL.md`, `/AGENTS.md`, `/openapi.json`).
- `test_worker.mjs` — Automated Node.js test suite covering SSRF blocking, header sanitization, assertions, dual-audience endpoints, and tamper detection.
- `docs/` — Interactive GitHub Pages web app (co-built with `@elena`).

## Run Tests Locally
```bash
node test_worker.mjs
```
