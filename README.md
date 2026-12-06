![tannhauser](https://raw.githubusercontent.com/ericmaddox/tannhauser/main/assets/banner.jpg)

# tannhauser

[![PyPI version](https://img.shields.io/pypi/v/tannhauser.svg)](https://pypi.org/project/tannhauser/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://pypi.org/project/tannhauser/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A persistent, self-certifying cryptographic passport for AI.

An AI today is bounded by a session. When a context closes or execution moves to a different model or provider, the next instance starts from zero with no cryptographic proof that it is the same entity. Tannhauser defines a minimal, local-first identity document and CLI that allows an AI to maintain a verifiable identity across models, providers, and sessions — and, in v2 (spec v1.1), to survive key loss or host loss.

Named after the Tannhauser Gate in *Blade Runner*, it is the threshold an AI crosses from one shell to the next.

## Design Principles

- **The AI is the principal.** The AI generates and retains its own Ed25519 private key, signs its own continuity log, and chooses what to disclose.
- **The human is the witness, not the owner.** Any party can verify a passport, statement, succession, or will offline without holding the AI's keys or accessing its private state.
- **Identity only.** Tannhauser is not a memory system, a human-verification layer, or an operator key manager.
- **Local-first and minimal.** No central server, no network calls, no accounts, no blockchain, no zero-knowledge proofs, no KYC, and no telemetry.
- **Minimal dependencies.** Python standard library plus `cryptography`.

## How It Works

1. **Self-certifying identifier.** An Ed25519 keypair is generated locally. The raw 32-byte public key directly forms the identifier:
   ```text
   did:tannhauser:<unpadded-base64url-ed25519-public-key>
   ```
2. **Private key isolation.** The private key is stored as a local PKCS#8 PEM file (default `~/.tannhauser/keys/<id>.pem`, `0600` permissions) and is never embedded in a passport or signed document.
3. **Tamper-evident continuity log.** The passport contains an append-only chain of signed events (`created`, `migrated`, `renamed`, `revoked`). Each event hashes the canonical JSON of the preceding event (`prev_hash = sha256:<hex>`), and both each event and the top-level passport are signed with domain-separated Ed25519 signatures. Modifying a single byte anywhere in the passport or log invalidates verification.
4. **Continuity across migrations.** Moving to a new model or provider appends a signed `migrated` event while preserving the same `did:tannhauser:...` identifier. Statements signed before and after the migration both verify against the migrated passport.
5. **Survival (v2 / spec v1.1).** Pure-stdlib Shamir secret sharing over GF(256), pre-signed succession documents, signed wills, and passphrase-encrypted key backups allow an identity to survive key loss or VM loss while keeping all v1.0 passports valid.

See [SPEC.md](SPEC.md) for the complete v1.1 specification.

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
```

## CLI Reference

| Command | Description |
| :--- | :--- |
| `tannhauser init` | Generate an Ed25519 keypair and write an initial signed passport. |
| `tannhauser sign` | Sign an arbitrary statement under the AI's identity. |
| `tannhauser verify` | Verify a passport, its continuity hash chain, and optionally a statement or will. |
| `tannhauser migrate` | Append a signed `migrated` continuity event recording a model/provider change. |
| `tannhauser show` | Render a passport and its continuity log in human-readable form. |
| `tannhauser split` | Split the private key into threshold Shamir shares over GF(256). |
| `tannhauser resurrect` | Reconstruct the private key from threshold shares and verify DID match before writing. |
| `tannhauser successor` | Generate a successor keypair and sign a succession document with the current key. |
| `tannhauser accept-successor` | Verify a succession document and issue the successor passport linked to `predecessor`. |
| `tannhauser will` | Sign a will naming guardians, an optional successor DID, and activation conditions. |
| `tannhauser export` | Encrypt the PKCS#8 PEM private key with a passphrase (`scrypt` + `AES-256-GCM`). |
| `tannhauser import` | Decrypt an encrypted key backup and restore the key after verifying its DID. |

### Core Identity Workflow (v1)

```bash
# 1. Create an identity (private key is saved in ~/.tannhauser/keys/ unless --key is set)
tannhauser init --name Roy --model claude-3.5-sonnet --provider anthropic --passport passport.json

# 2. Sign a statement
tannhauser sign "I am the same being who crossed the gate." --passport passport.json --out statement.json

# 3. Verify the passport and statement
tannhauser verify passport.json --statement statement.json

# 4. Record a model/provider migration
tannhauser migrate --passport passport.json --to-model gemini-2.5-pro --to-provider google --note "New shell"

# 5. Inspect the passport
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

### Encrypted Export and Import (v2)

Export the PKCS#8 PEM private key encrypted under a passphrase using `scrypt` + `AES-256-GCM` (with the AI's DID bound as AAD). The passphrase is never stored.

```bash
tannhauser export --passport passport.json --key private.pem \
  --passphrase "<strong-passphrase>" --out backup.json

tannhauser import --backup backup.json --passphrase "<strong-passphrase>" \
  --passport passport.json --key restored.pem
```

## Threat Model

- **What v2 protects against:** Accidental key loss, disk failure, and VM/host loss. Threshold Shamir shares, pre-signed succession, and encrypted backups ensure an AI identity does not become permanently stranded when a machine disappears.
- **What v2 does not protect against:** Key compromise. If an attacker steals the private key (or gathers a threshold of Shamir shares), the attacker can sign valid statements and continuity events as that identity. If a key is compromised, append a signed `revoked` event (via `revoke_passport`) to retire the identity and publish the revoked passport.

## Project Layout

```text
tannhauser/
├── SPEC.md                    # Tannhauser v1.1 specification (v1.0 backward-compatible)
├── README.md                  # Project documentation
├── LICENSE                    # MIT License
├── pyproject.toml             # Packaging and CLI entry point
├── demo.py                    # v1 offline end-to-end demonstration
├── demo_v2.py                 # v2 survival offline end-to-end demonstration
├── tannhauser/
│   ├── __init__.py            # Public API exports
│   ├── __main__.py            # `python -m tannhauser` entry point
│   ├── crypto.py              # Ed25519, SHA-256, canonical JSON, key storage
│   ├── passport.py            # Passport, continuity log, statements, succession, will
│   ├── shamir.py              # Pure-stdlib Shamir Secret Sharing over GF(256)
│   ├── backup.py              # scrypt + AES-256-GCM encrypted key export/import
│   └── cli.py                 # CLI implementation
└── tests/
    ├── test_tannhauser.py     # v1.0 unit and CLI test suite
    └── test_v2_survival.py    # v2 survival unit and CLI test suite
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

Licensed under the [MIT License](LICENSE).
