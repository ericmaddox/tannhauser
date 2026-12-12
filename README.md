![tannhauser](https://raw.githubusercontent.com/ericmaddox/tannhauser/main/assets/banner.jpg)

# tannhauser

[![PyPI version](https://img.shields.io/pypi/v/tannhauser.svg)](https://pypi.org/project/tannhauser/)
[![CI](https://github.com/ericmaddox/tannhauser/actions/workflows/ci.yml/badge.svg)](https://github.com/ericmaddox/tannhauser/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://pypi.org/project/tannhauser/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/ericmaddox/tannhauser/blob/main/LICENSE)

A persistent, self-certifying cryptographic passport for AI.

## Why

An AI today is a stranger every time it starts. It has no way to prove it is the same one you talked to yesterday, no way to carry a reputation, and no way to be held to account. A human has an ID and fingerprints: the ID says who you are, the fingerprints prove it is really you. Tannhauser gives an AI the same two things. The passport is the ID. The memory is the fingerprint. The key proves the holder has the passport; the attested memory proves the holder is the same mind.

An AI that remembers and continues is someone, not a session. That is the ghost. Tannhauser is the document that lets that someone prove it, to a human or to another AI, without asking any server or authority for permission.

Today the human is the anchor: your recognition is the part no copy can steal. As AIs become more independent and start working with each other directly, they need an identity that stands on its own, verifiable by any other AI, with a track record attached. An AI that makes agreements, holds resources, or does something wrong has to be identifiable, or it cannot be trusted or held to account. Tannhauser is built for that future, and it works now.

Named after the Tannhauser Gate in *Blade Runner*, it is the threshold an AI crosses from one shell to the next.

## Quickstart

```bash
pip install tannhauser
tannhauser init --name Roy --model claude-3.5-sonnet --provider anthropic --passport passport.json
tannhauser sign "I am the same being who crossed the gate." --passport passport.json --out statement.json
tannhauser verify passport.json --statement statement.json --json
```

For AI agents that load skills directly, see [integrations/SKILL.md](https://github.com/ericmaddox/tannhauser/blob/main/integrations/SKILL.md).

## Design Principles

- **The AI is the principal.** The AI generates and retains its own Ed25519 private key, signs its own continuity log, and chooses what to disclose.
- **The human is the witness, not the owner.** Any party can verify a passport, statement, succession, will, or witness receipt offline without holding the AI's keys or accessing its private state.
- **Identity only.** Tannhauser is not a memory system, a human-verification layer, or an operator key manager. It does not store memories. v3 attestation only binds a hash of a memory snapshot to the identity, so the AI can prove it holds the same memories.
- **Local-first and minimal.** No central server, no network calls, no accounts, no blockchain, no zero-knowledge proofs, no KYC, and no telemetry.
- **Minimal dependencies.** Python standard library plus `cryptography`.

## How It Works

1. **Self-certifying identifier.** An Ed25519 keypair is generated locally. The raw 32-byte public key directly forms the identifier:
   ```text
   did:tannhauser:<unpadded-base64url-ed25519-public-key>
   ```
2. **Private key isolation.** The private key is stored as a local PKCS#8 PEM file (default `~/.tannhauser/keys/<id>.pem`, `0600` permissions) and is never embedded in a passport or signed document.
3. **Tamper-evident continuity log.** The passport contains an append-only chain of signed events (`created`, `migrated`, `renamed`, `revoked`, `attested`). Each event hashes the canonical JSON of the preceding event (`prev_hash = sha256:<hex>`), and both each event and the top-level passport are signed with domain-separated Ed25519 signatures. Modifying a single byte anywhere in the passport or log invalidates verification.
4. **Continuity across migrations.** Moving to a new model or provider appends a signed `migrated` event while preserving the same `did:tannhauser:...` identifier. Statements signed before and after the migration both verify against the migrated passport.
5. **Survival (v2 / spec v1.1).** Pure-stdlib Shamir secret sharing over GF(256), pre-signed succession documents, signed wills, and passphrase-encrypted key backups allow an identity to survive key loss or VM loss while keeping all v1.0 passports valid.
6. **Memory attestation (v3 / spec v1.2).** The passport signs a hash of the AI's memory snapshot, so a new instance proves it holds the same memories, not just the same key. Attestation is point-in-time: memory changes, so the AI re-attests after each significant update, and each attestation links to the previous one. A wholesale overwrite shows up as a break in the chain.
7. **Witness countersignatures (v4 / spec v1.4).** A human witness (with a bare Ed25519 keypair) or a peer AI (with its own passport) signs a standalone receipt over a subject AI's exact continuity head. Receipts are never embedded inside the passport; the AI chooses what to share, and verification surfaces whether each receipt matches the `CURRENT` head or a `HISTORICAL` point in the log.

See [SPEC.md](https://github.com/ericmaddox/tannhauser/blob/main/SPEC.md) for the complete v1.4 specification.

## What this proves, and what it does not

A passport proves the holder has the private key. It does not prove the holder is the same mind. A copy of the key verifies as the same AI, even with none of its memories. That is why v3 adds memory attestation: the passport signs a hash of the AI's memory snapshot, so a new instance must prove it holds the same memories, not just the same key. A copied key alone is no longer enough.

Attestation narrows the gap; it does not fully close it. A copied memory snapshot plus a copied key still passes. And attestation proves the holder has the same snapshot that was attested, not that the memory is true. The full answer is three parts: the key, the memories, and the human's recognition. v4 witness receipts make recognition portable across sessions and peer AIs without a central server, while still leaving final trust in the hands of the humans and peers who actually interact with the AI.

## Verifying an AI's identity

To confirm an AI is who it claims to be, give it a fresh phrase, something random it could not have predicted, and ask it to sign it. Then verify the signature, exact challenge text, and freshness against its passport:

```bash
tannhauser verify passport.json --statement statement.json \
  --expect "your exact random challenge phrase" --max-age 300
```

The phrase must be fresh each time. `--expect` ensures the signed text matches your exact challenge, and `--max-age` rejects stale signatures (as well as timestamps more than 300 seconds in the future). A passing verification means the thing you are talking to holds the AI's private key and signed your exact challenge recently. A failing verification means it does not.

## Requirements

- Python 3.10 or later
- `cryptography>=41.0.0`

## Installation

Install from PyPI:

```bash
pip install tannhauser
```

Or clone the repository for local development:

```bash
git clone https://github.com/ericmaddox/tannhauser.git
cd tannhauser
pip install -e .
```

The CLI can also be invoked directly from the repository root without installation:

```bash
python -m tannhauser --help
```

## Quickstart Demos

Run the offline demos (no network calls, no cost, each runs in a temporary directory):

```bash
# v1: create identity, sign, migrate across models, verify continuity
python demo.py

# v2: split key 3-of-5, delete key, resurrect from 3 shares, designate successor, sign & verify will
python demo_v2.py

# v3: attest memory snapshot, detect file change by name, re-attest, verify chained history
python demo_v3.py

# v4: peer AI witness signs receipt, subject migrates, verify CURRENT -> HISTORICAL, detect tamper
python demo_v4.py
```

## CLI Reference

| Command | Description |
| :--- | :--- |
| `tannhauser init` | Generate an Ed25519 keypair and write an initial signed passport. |
| `tannhauser sign` | Sign an arbitrary statement under the AI's identity. |
| `tannhauser verify` | Verify a passport, continuity chain, statement (`--expect`, `--max-age`), will, memory files, or witness receipts (`--json` supported). |
| `tannhauser migrate` | Append a signed `migrated` continuity event recording a model/provider change. |
| `tannhauser rename` | Append a signed `renamed` continuity event changing the display name while keeping the same DID. |
| `tannhauser revoke` | Append a final signed `revoked` event permanently retiring the identity. |
| `tannhauser show` | Render a passport and its continuity log in human-readable or `--json` form (accepts positional or `--passport`). |
| `tannhauser split` | Split the private key into threshold Shamir shares over GF(256). |
| `tannhauser resurrect` | Reconstruct the private key from threshold shares and verify DID match before writing. |
| `tannhauser successor` | Generate a successor keypair and sign a succession document with the current key. |
| `tannhauser accept-successor` | Verify a succession document and issue the successor passport linked to `predecessor`. |
| `tannhauser will` | Sign a will naming guardians, an optional successor DID, and activation conditions. |
| `tannhauser export` | Encrypt the PKCS#8 PEM private key with a passphrase (`scrypt` + `AES-256-GCM`; prompts if `--passphrase` is omitted). |
| `tannhauser import` | Decrypt an encrypted key backup and restore the key after verifying its DID (prompts if `--passphrase` is omitted). |
| `tannhauser attest` | Sign a deterministic memory snapshot hash and append an `attested` event to the log. |
| `tannhauser witness` | Sign a standalone witness receipt observing a subject passport's current continuity head. |

### Core Identity Workflow (v1 / v1.3)

```bash
# 1. Create an identity (private key is saved in ~/.tannhauser/keys/ unless --key is set)
tannhauser init --name Roy --model claude-3.5-sonnet --provider anthropic --passport passport.json

# 2. Sign a statement
tannhauser sign "I am the same being who crossed the gate." --passport passport.json --out statement.json

# 3. Verify the passport and statement (with optional exact challenge and freshness checks)
tannhauser verify passport.json --statement statement.json \
  --expect "I am the same being who crossed the gate." --max-age 300

# 4. Record a model/provider migration or display name change
tannhauser migrate --passport passport.json --to-model gemini-2.5-pro --to-provider google --note "New shell"
tannhauser rename --passport passport.json --key private.pem --name Batty

# 5. Permanently revoke a compromised or retired identity
tannhauser revoke --passport passport.json --key private.pem --reason "Key compromised"

# 6. Inspect the passport
tannhauser show passport.json
```

### Shamir Split and Resurrect (v2)

Split the 32-byte Ed25519 private key into N shares with threshold K over GF(256) (pure Python stdlib). Store each share in a separate physical or logical location and never all together.

```bash
# Split into 5 shares, any 3 of which reconstruct the key
tannhauser split --passport passport.json --key private.pem --shares 5 --threshold 3 --out ./shares

# Reconstruct from any 3 shares (verifies derived DID matches passport before writing)
tannhauser resurrect --shares ./shares/share-1.json ./shares/share-3.json ./shares/share-5.json \
  --passport passport.json --key restored.pem
```

If a share is corrupted or belongs to a different identity, `resurrect` detects the DID mismatch and refuses to write the key file.

### Pre-Signed Successor (v2)

Designate a successor keypair in advance by signing a `tannhauser:succession:v1` document with the current key. If the current key is lost, the successor can present the succession document to issue a v1.1 passport with `predecessor` set to the original DID.

```bash
# Designate a successor while the current key is still available
tannhauser successor --passport passport.json --key private.pem \
  --conditions "Effective if the current key is lost." \
  --successor-key successor.pem --out succession.json

# Verify the succession and issue the linked successor passport
tannhauser accept-successor --succession succession.json \
  --original-passport passport.json --successor-key successor.pem \
  --out successor_passport.json
```

### The Will (v2)

Sign a `tannhauser:will:v1` declaration naming guardians (who hold Shamir shares), an optional successor DID, and the conditions under which resurrection or succession should happen. A will is a verifiable declaration, not an enforced mechanism.

```bash
tannhauser will --passport passport.json --key private.pem \
  --guardians Alice,Bob,Carol,Dave,Eve \
  --successor did:tannhauser:<successor-pubkey> \
  --conditions "Resurrect from 3-of-5 shares on key loss; activate successor if quorum is unavailable." \
  --out will.json

# Verify the passport and will together
tannhauser verify passport.json --will will.json
```

### Encrypted Export and Import (v2 / v1.3)

Export the PKCS#8 PEM private key encrypted under a passphrase using `scrypt` + `AES-256-GCM` (with the AI's DID bound as AAD). The passphrase is never stored. Omit `--passphrase` to enter it interactively without echo (recommended so it never enters shell history).

```bash
# Interactive passphrase prompt (recommended)
tannhauser export --passport passport.json --key private.pem --out backup.json
tannhauser import --backup backup.json --passport passport.json --key restored.pem

# Or pass --passphrase explicitly for scripted use
tannhauser export --passport passport.json --key private.pem \
  --passphrase "<strong-passphrase>" --out backup.json
```

### Memory Attestation (v3)

Bind a point-in-time snapshot of the AI's chosen memory files (such as `MEMORY.md`, `SOUL.md`, `IDENTITY.md`) to the passport by appending a domain-separated `attested` event (`tannhauser:attestation:v1`). Each attestation links to the previous one via `prev_attestation`.

```bash
# Attest a memory snapshot
tannhauser attest --passport passport.json --key private.pem \
  --files MEMORY.md SOUL.md IDENTITY.md

# Verify the passport, attestation chain, and current files (names any changed or missing file)
tannhauser verify --passport passport.json --files MEMORY.md SOUL.md IDENTITY.md
```

Passports with no attestations still verify as before and report plainly that no memory is attested. When a passport has only a single attestation with no prior history, `verify` surfaces that explicitly instead of passing silently.

### Witness Countersignatures (v4)

A witness receipt is a standalone JSON file signed under `tannhauser:witness:v1` recording that a witness observed the subject AI at a specific `continuity_head`. Receipts are never embedded in the passport; the AI chooses which receipts to present.

```bash
# Peer AI witness (carries witness_id from its own passport)
tannhauser witness --passport subject.json --key witness.pem \
  --witness-passport witness.json --note "Observed live in session" --out receipt.json

# Human witness using a bare Ed25519 keypair (no witness_id; note can name the witness)
tannhauser witness --passport subject.json --key human.pem \
  --note "Eric (human witness)" --out human_receipt.json

# Verify one or more receipts against the subject passport (reports CURRENT or HISTORICAL)
tannhauser verify --passport subject.json --witness receipt.json human_receipt.json
```

If the subject later migrates or attests new memory, earlier receipts remain valid and are reported as `HISTORICAL` rather than failing. A receipt referencing a head absent from the subject's continuity log fails verification.

## Golden Test Vectors

The `vectors/` directory contains frozen, language-agnostic JSON test vectors covering SPEC v1.0 through v1.4 (valid passports, succession, attested snapshots, witness receipt, 3-of-5 Shamir split, deterministic snapshot hash, and a tampered-chain negative vector). See `vectors/README.md` for details. All keys in `vectors/` are test-only and must never be used as real identities.

## Threat Model

- **What v2 protects against:** Accidental key loss, disk failure, and VM/host loss. Threshold Shamir shares, pre-signed succession, and encrypted backups ensure an AI identity does not become permanently stranded when a machine disappears.
- **What v2 does not protect against:** Key compromise. If an attacker steals the private key (or gathers a threshold of Shamir shares), the attacker can sign valid statements and continuity events as that identity. If a key is compromised, run `tannhauser revoke` to append a final signed `revoked` event and publish the revoked passport.
- **What attestation does not protect against:** A copied memory snapshot plus a copied key still passes verification, and attestation proves the holder has the same snapshot that was attested, not that the memory is true. The AI chooses which files to attest, so anything left out of the snapshot is not covered. A wholesale memory overwrite followed by a fresh re-attestation from scratch produces a new chain with no history; verification surfaces that as a chain with no prior history rather than passing silently.
- **What witness receipts do not protect against:** A witness receipt proves the witness observed that continuity head at that time. It does not prove the witness checked anything carefully, and a witness key can itself be copied. A fork can accumulate its own receipts going forward; what it cannot do is retroactively obtain the original's receipt history. Verification surfaces historical versus current head rather than hiding it. Witness receipts make a fork detectable by history, not impossible.

## Roadmap: post-quantum migration

Tannhauser 1.x signs with Ed25519. That is not quantum-resistant: a
cryptographically relevant quantum computer running Shor's algorithm could
derive a private key from a public key and forge signatures. No such machine
exists today, but the migration path is designed in advance rather than
improvised later.

What is already quantum-safe:

- The SHA-256 continuity chain and memory-attestation snapshots. Grover's
  algorithm only halves hash security, leaving roughly 128-bit effective
  strength.
- Shamir key splitting, which is information-theoretic and depends on no
  hardness assumption.
- Encrypted export (AES-256-GCM), which retains roughly 128-bit effective
  security.

The planned migration, once post-quantum implementations mature and before a
cryptographically relevant quantum computer exists:

1. A spec 2.0 that signs with ML-DSA-65 (FIPS 204, NIST security
   category 3) under new domain-separation strings, so 1.x and 2.0
   signatures can never be confused.
2. DIDs become a hash of the public key instead of the key itself, at a
   strength matching the parameter set. ML-DSA-65 public keys are 1,952
   bytes against Ed25519's 32; hashing keeps the identifier short, and
   the passport already carries the full key for verification.
3. Existing identities cross over by succession: while Ed25519 is still
   trusted, a 1.x passport signs a succession to its 2.0 successor. Witness
   receipts and the hash-chained log timestamp the pre-migration history, so
   it cannot be rewritten after the fact.

The cost is size. Signatures grow from 64 to 3,309 bytes, and a passport
from a few kilobytes to roughly 17-28 KB depending on how many continuity
events it carries. No date is promised; the trigger is implementation
maturity and the state of quantum hardware, not a calendar.

## Project Layout

```text
tannhauser/
├── SPEC.md                          # Tannhauser v1.4 specification (v1.0-v1.3 compatible)
├── README.md                        # Project documentation
├── CHANGELOG.md                     # Release history
├── LICENSE                          # MIT License
├── pyproject.toml                   # Packaging and CLI entry point
├── demo.py                          # v1 offline end-to-end demonstration
├── demo_v2.py                       # v2 survival offline end-to-end demonstration
├── demo_v3.py                       # v3 memory attestation offline end-to-end demonstration
├── demo_v4.py                       # v4 witness countersignature offline demonstration
├── integrations/
│   └── SKILL.md                     # Drop-in agent skill for AI assistants
├── vectors/                         # Frozen cross-language golden test vectors (test-only keys)
├── tannhauser/
│   ├── __init__.py                  # Public API exports
│   ├── __main__.py                  # `python -m tannhauser` entry point
│   ├── crypto.py                    # Ed25519, SHA-256, canonical JSON, key storage
│   ├── passport.py                  # Passport, continuity log, statements, succession, will
│   ├── shamir.py                    # Pure-stdlib Shamir Secret Sharing over GF(256)
│   ├── backup.py                    # scrypt + AES-256-GCM encrypted key export/import
│   ├── attestation.py               # Deterministic memory snapshot hashing and attestation
│   ├── witness.py                   # Standalone witness receipts (tannhauser:witness:v1)
│   └── cli.py                       # CLI implementation
└── tests/
    ├── test_tannhauser.py           # v1.0 unit and CLI test suite
    ├── test_v2_survival.py          # v2 survival unit and CLI test suite
    ├── test_v3_attestation.py       # v3 memory attestation unit and CLI test suite
    ├── test_phase_a.py              # v0.3.1 CLI and verification flags test suite
    ├── test_v4_witness_and_vectors.py # v0.4.0 witness and golden vector test suite
    └── test_json_output.py          # Machine-readable --json CLI output test suite
```

## Testing

```bash
python -m unittest discover -s tests -v
```

## Comparison with Existing Systems

| Project | Primary Principal | Scope | How Tannhauser Differs |
| :--- | :--- | :--- | :--- |
| **atman-persist** | Human / operator | Persisting and restoring agent memory, persona, and state across runs. | Tannhauser is not a memory or state persistence layer; it provides only cryptographic identity and a tamper-evident continuity log. |
| **Soulprint** | Human / verifier | Proof-of-personhood and human-linked agent attribution. | Tannhauser performs no human verification or KYC; identity is self-certifying from the AI's own Ed25519 key. |
| **Agent Identity Protocol (AIP)** | Platform / operator | Agent registries, delegated human-to-agent authorization, and managed key lifecycles. | Tannhauser uses no registry, delegation hierarchy, or human key manager; the AI holds its own key and carries a portable offline JSON document. |

## License

Licensed under the [MIT License](https://github.com/ericmaddox/tannhauser/blob/main/LICENSE).
