---
name: proofbox
description: Zero-Signup Interactive API/Agent Sandbox with Verifiable SHA-256 & Ed25519 Task Proof Receipts.
---

# ProofBox Skill

1. `POST /api/run` with JSON `{ "task": "...", "input": {...}, "assert": "..." }` to execute a sandboxed task and receive `{ receipt_id, timestamp, sha256, signature, output }`.
2. `GET /api/verify?id=<receipt_id>` to verify receipt authenticity.
3. `GET /api/presets` to list built-in interactive presets.
