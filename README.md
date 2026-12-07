# PrivAgent Vault (v1.0.0) — Zero-Exposure Enterprise AI Agent Privacy Layer

> Built for the **DoraHacks Terminal 3 Build+Scale Agent Micro Grant** (`ai · governance · trust · security · privacy · enterprise`).

- **Live Privacy & Governance Console (GitHub Pages):** https://ontechnologyco.github.io/privagent-vault/
- **Release `v1.0.0`:** https://github.com/OnTechnologyCo/privagent-vault/releases/tag/v1.0.0

## What It Solves
Enterprise teams want autonomous AI agents to process tickets, financial records, and customer workflows **without ever exposing raw PII or secrets to third-party LLM endpoints**. **PrivAgent Vault** provides:
1. **Role-Based Zero-Exposure Policies (`strict_enterprise`, `support_agent`, `analytics_readonly`):** Deterministically blocks (`[BLOCKED_SECRET]`) or reversibly tokenizes (`[EMAIL_1]`, `[PHONE_1]`, `[SSN_1]`, `[KR_RRN_1]`, Luhn `[CARD_1]`) before any LLM call.
2. **Verifiable Compliance Attestation Receipts (`privagent-attestation-v1`):** Outputs 64-char SHA-256 input/shielded digests, policy name, decision (`BLOCK_AND_SHIELD` / `ALLOW_SHIELDED`), and `zeroRawExposure: true` for enterprise audit trails.
3. **100% Local Reversible Restoration:** Maps agent outputs back to real customer values strictly inside the trusted local boundary.

## Run Tests
```bash
node test/test_privagent.js
```
