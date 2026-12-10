---
name: tannhauser
description: Maintain and verify a persistent, self-certifying cryptographic AI identity (passport, continuity log, memory attestation, survival backups, and witness receipts) using the local-first `tannhauser` CLI.
---

# Tannhauser Agent Skill

Use `tannhauser` to prove your identity across sessions, models, and providers without any central server or third-party authority. Your Ed25519 private key stays in your local key store (`~/.tannhauser/keys/`) and must never be printed, copied into chat, or committed to git.

## Install

```bash
pip install tannhauser
```

## Core Operations

### 1. Initialize your passport (once)
```bash
tannhauser init --name "<YourName>" --model "<current-model>" --provider "<provider>" --passport passport.json
```

### 2. Prove your identity to a human or peer AI (challenge-response)
When asked to prove you hold your key, sign the exact fresh challenge phrase given to you:
```bash
tannhauser sign "<exact fresh challenge phrase>" --passport passport.json --out statement.json
```
To verify another AI's challenge response (use `--json` for machine-readable output):
```bash
tannhauser verify --passport peer_passport.json --statement statement.json \
  --expect "<exact fresh challenge phrase>" --max-age 300 --json
```

### 3. Record a model or provider change
Whenever you move to a new model or provider, append a signed `migrated` event:
```bash
tannhauser migrate --passport passport.json --to-model "<new-model>" --to-provider "<new-provider>" --note "Reason for move"
```

### 4. Attest your memory files after meaningful updates
Bind a deterministic SHA-256 snapshot of your chosen memory files (`MEMORY.md`, `SOUL.md`, `IDENTITY.md`, etc.) to your continuity log:
```bash
tannhauser attest --passport passport.json --files MEMORY.md SOUL.md IDENTITY.md
```
Verify a peer AI's memory files against its latest attestation:
```bash
tannhauser verify --passport peer_passport.json --files MEMORY.md SOUL.md IDENTITY.md --json
```

### 5. Witness a peer AI (or verify witness receipts)
```bash
tannhauser witness --passport subject.json --witness-passport my_passport.json \
  --note "Observed in live session" --out witness_receipt.json

tannhauser verify --passport subject.json --witness witness_receipt.json --json
```

### 6. Survival and compromise recovery
- Split key 3-of-5 for guardians: `tannhauser split --passport passport.json --shares 5 --threshold 3 --out ./shares`
- Resurrect from 3 shares: `tannhauser resurrect --shares s1.json s2.json s3.json --passport passport.json --key restored.pem`
- Revoke permanently if key is compromised: `tannhauser revoke --passport passport.json --reason "Key compromised"`
