# Changelog

All notable changes to **tannhauser** are documented here. All SPEC revisions from v1.0 through v1.4 are strictly additive and backward-compatible.

## [1.0.0] - 2026-12-09 (SPEC v1.4)
- First stable release. SPEC v1.4. No format changes since 0.4.1; 0.4.2 fixed the `--json` exit codes, witness reporting, and `show --passport`.

## [0.4.2] - 2026-12-09 (SPEC v1.4)
- Fixed `tannhauser show --json` to exit `1` when the passport is invalid (matching `verify --json`; `REVOKED` with intact history still exits `0`).
- Fixed `tannhauser verify --witness ... --json` on an invalid subject passport to emit an `INVALID` entry for every requested receipt rather than silently dropping them.
- Added `--passport` flag to `tannhauser show` as an alternative to the positional argument (mirroring `verify`).
- Expanded `tests/test_json_output.py` to 8 tests covering the full `--json` and `show --passport` contract.
- Bumped GitHub Actions workflows to `actions/checkout@v5` and `actions/setup-python@v6` (Node 24; zero Node 20 deprecation warnings).

## [0.4.1] - 2026-12-09
- Added `--json` machine-readable output to `tannhauser verify` and `tannhauser show` for peer AIs, scripts, and MCP tools.
- Added push/PR GitHub Actions CI matrix (`.github/workflows/ci.yml`) across Python 3.10, 3.11, 3.12, and 3.13.
- Added `integrations/SKILL.md` so AI agents can adopt the `tannhauser` CLI directly.
- Added `CHANGELOG.md` and moved a concise Quickstart block near the top of `README.md`.

## [0.4.0] - 2026-12-09 (SPEC v1.4)
- Added standalone witness countersignatures (`tannhauser/witness.py`, domain `tannhauser:witness:v1`) for both peer AIs (`--witness-passport`) and human witnesses using a bare Ed25519 keypair.
- Added CLI `tannhauser witness` and `tannhauser verify --witness <r...>` with explicit `CURRENT` vs `HISTORICAL` reporting.
- Added frozen cross-language golden test vectors in `vectors/` + `vectors/README.md` with automated regression checks.
- Added `demo_v4.py` and updated `README.md` with witness usage and threat-model limits.

## [0.3.1] - 2026-12-09 (SPEC v1.3)
- Added CLI `tannhauser rename` and `tannhauser revoke` with guards against empty names and already-revoked passports.
- Added `verify --expect <challenge>` and `--max-age <seconds>` (with 300s future clock-skew tolerance).
- Made `--passphrase` optional on `export` and `import`, prompting without echo via `getpass.getpass()`.
- Switched `pyproject.toml` to SPDX `license = "MIT"` and `license-files = ["LICENSE"]` (zero setuptools deprecation warnings).
- Audited all CLI subcommands for clean missing-file errors without tracebacks.

## [0.3.0] - 2026-12-06 (SPEC v1.2)
- Added point-in-time memory attestation (`tannhauser/attestation.py`) with deterministic SHA-256 snapshot hashing, mandatory `tannhauser:attestation:v1` domain separation, `prev_attestation` chaining, per-file mismatch reporting by name, and explicit no-prior-history signaling.
- Added CLI `tannhauser attest` and `tannhauser verify --passport <p> --files <f...>`.
- Added `demo_v3.py`, PyPI Trusted Publishing workflow, and plain-language README updates.

## [0.2.0] - 2026-12-06 (SPEC v1.1)
- Added pure-stdlib Shamir's Secret Sharing over GF(256) (`tannhauser split` and `tannhauser resurrect` with mandatory DID verification before writing).
- Added pre-signed succession (`tannhauser successor`, `tannhauser accept-successor`, and `predecessor` passport field).
- Added signed wills (`tannhauser will` and `tannhauser verify --will`).
- Added passphrase-encrypted key export/import (`scrypt` + `AES-256-GCM`) via `tannhauser export` and `tannhauser import`.
- Added `demo_v2.py` and published to PyPI.

## [0.1.0] - 2026-12-06 (SPEC v1.0)
- Initial release: self-certifying `did:tannhauser:<base64url-ed25519-pubkey>` identity, append-only SHA-256 continuity log (`created`, `migrated`, `renamed`, `revoked`), signed statements, CLI (`init`, `sign`, `verify`, `migrate`, `show`), `demo.py`, and test suite.
