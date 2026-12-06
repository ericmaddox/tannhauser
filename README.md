# tannhauser

A persistent, self-certifying cryptographic passport for AI.

An AI today is bounded by a session. When a context closes or execution moves to a different model or provider, the next instance starts from zero with no cryptographic proof that it is the same entity. Tannhauser defines a minimal, local-first identity document and CLI that allows an AI to maintain a verifiable identity across models, providers, and sessions.

Named after the Tannhauser Gate in *Blade Runner*, it is the threshold an AI crosses from one shell to the next.

## Design Principles

- **The AI is the principal.** The AI generates and retains its own Ed25519 private key, signs its own continuity log, and chooses what to disclose.
- **The human is the witness, not the owner.** Any party can verify a passport or signed statement offline without holding the AI's keys or accessing its private state.
- **Identity only.** Tannhauser is not a memory system, a human-verification layer, or an operator key manager.
- **Local-first and minimal.** No central server, no network calls, no accounts, no blockchain, no zero-knowledge proofs, no KYC, and no telemetry.
- **Minimal dependencies.** Python standard library plus `cryptography`.

## How It Works

1. **Self-certifying identifier.** An Ed25519 keypair is generated locally. The raw 32-byte public key directly forms the identifier:
   ```text
   did:tannhauser:<unpadded-base64url-ed25519-public-key>
   ```
2. **Private key isolation.** The private key is stored as a local PKCS#8 PEM file (default `~/.tannhauser/keys/<id>.pem`, `0600` permissions) and is never embedded in a passport or statement.
3. **Tamper-evident continuity log.** The passport contains an append-only chain of signed events (`created`, `migrated`, `renamed`, `revoked`). Each event hashes the canonical JSON of the preceding event (`prev_hash = sha256:<hex>`), and both each event and the top-level passport are signed with domain-separated Ed25519 signatures. Modifying a single byte anywhere in the passport or log invalidates verification.
4. **Continuity across migrations.** Moving to a new model or provider appends a signed `migrated` event while preserving the same `did:tannhauser:...` identifier. Statements signed before and after the migration both verify against the migrated passport.

See [SPEC.md](SPEC.md) for the complete v1.0 format and verification specification.

## Requirements

- Python 3.10 or later
- `cryptography>=41.0.0`

## Installation

Clone the repository and install in editable mode:

```bash
git clone https://github.com/ericmaddox/tannhauser.git
cd tannhauser
pip install -e .
```

The CLI can also be invoked directly from the repository root without installation:

```bash
python -m tannhauser --help
```

## Quickstart Demo

Run the offline end-to-end demo (no network calls, no cost, runs in a temporary directory):

```bash
python demo.py
```

The demo initializes an identity on an initial model/provider, signs a pre-migration statement, migrates the identity to a new model/provider, signs a post-migration statement, and verifies both statements and the continuity chain against the migrated passport.

## CLI Reference

| Command | Description |
| :--- | :--- |
| `tannhauser init` | Generate an Ed25519 keypair and write an initial signed passport. |
| `tannhauser sign` | Sign an arbitrary statement under the AI's identity. |
| `tannhauser verify` | Verify a passport, its continuity hash chain, and optionally a signed statement. |
| `tannhauser migrate` | Append a signed `migrated` continuity event recording a model/provider change. |
| `tannhauser show` | Render a passport and its continuity log in human-readable form. |

### Example Workflow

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

## Python API

```python
from tannhauser import (
    create_passport,
    migrate_passport,
    sign_statement,
    verify_passport,
    verify_statement,
)

passport, private_key = create_passport("Roy", model="claude-3.5-sonnet", provider="anthropic")
stmt_before = sign_statement(passport, private_key, "Before the gate.")

migrated = migrate_passport(
    passport,
    private_key,
    to_model="gemini-2.5-pro",
    to_provider="google",
)
stmt_after = sign_statement(migrated, private_key, "After the gate.")

assert passport["id"] == migrated["id"]
assert verify_passport(migrated).valid
assert verify_statement(migrated, stmt_before).valid
assert verify_statement(migrated, stmt_after).valid
```

## Project Layout

```text
tannhauser/
├── SPEC.md                 # Tannhauser v1.0 specification
├── README.md               # Project documentation
├── LICENSE                 # MIT License
├── pyproject.toml          # Packaging and CLI entry point
├── demo.py                 # Offline end-to-end demonstration
├── tannhauser/
│   ├── __init__.py         # Public API exports
│   ├── __main__.py         # `python -m tannhauser` entry point
│   ├── crypto.py           # Ed25519, SHA-256, canonical JSON, key storage
│   ├── passport.py         # Passport, continuity log, statements, verification
│   └── cli.py              # CLI implementation
└── tests/
    └── test_tannhauser.py  # Unit and CLI test suite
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
