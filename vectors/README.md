# Tannhauser Golden Test Vectors

**WARNING: All cryptographic keys in this directory are TEST-ONLY.** They were derived from fixed public test seeds (`0x11 * 32`, `0x22 * 32`, `0x33 * 32`) solely for cross-language verification. Never use any key or passport in this directory as a real identity.

These files were generated once from the reference Python implementation of SPEC v1.4 and frozen. The reference test suite (`tests/test_v4_witness_and_vectors.py`) loads and verifies every file here on every run so the vectors cannot drift or rot silently.

## Vector Files

| File | Spec | Expected Verification Outcome |
| :--- | :--- | :--- |
| `v1_0_passport.json` | v1.0 | **PASS** — Valid 2-event passport (`created` -> `migrated`). |
| `v1_1_succession.json` | v1.1 | **PASS** — Valid `tannhauser:succession:v1` document signed by `v1_0_passport.json`. |
| `v1_1_successor_passport.json` | v1.1 | **PASS** — Valid successor passport with `predecessor` equal to `v1_0_passport.json`'s `id`. |
| `v1_2_attested_passport.json` | v1.2 | **PASS** — Valid 4-event passport with 2 chained `attested` events (`tannhauser:attestation:v1`). |
| `v1_4_witness_receipt.json` | v1.4 | **PASS (`CURRENT`)** — Valid standalone `tannhauser:witness:v1` receipt observing `v1_2_attested_passport.json` at its head. |
| `shamir_3of5.json` | v1.1 | **PASS** — Fixed 32-byte test key (`raw_private_key_hex`) and 5 GF(256) shares (threshold 3). Any 3 of the 5 shares MUST reconstruct `raw_private_key_hex` and derive `id`. |
| `snapshot_hash.json` | v1.2 | **PASS** — Fixed UTF-8 file contents, expected per-file SHA-256 digests, and expected deterministic `snapshot_hash`. |
| `canonical_json.json` | v1.4 | **PASS** — Cross-language canonical JSON cases (Unicode code-point key sorting vs UTF-16 surrogates, `ensure_ascii=False`, escapes, nested objects) with expected UTF-8 bytes and SHA-256 digests. |
| `tampered_chain_passport.json` | v1.0 | **FAIL** — Negative vector: event 0's `data.model` was modified after signing, breaking event 0's signature, event 1's `prev_hash`, and the passport signature. |

## Using These Vectors in Another Language

1. Parse each JSON file and run your implementation's canonical JSON, SHA-256, and domain-separated Ed25519 verifiers against `v1_0_passport.json`, `v1_1_succession.json`, `v1_1_successor_passport.json`, `v1_2_attested_passport.json`, and `v1_4_witness_receipt.json`. All five must pass.
2. Verify `tampered_chain_passport.json` and confirm your verifier rejects it.
3. For `snapshot_hash.json`, hash each file's UTF-8 bytes, verify each matches `file_hashes[name]`, and verify your canonical snapshot hash matches `snapshot_hash`.
4. For `shamir_3of5.json`, reconstruct the 32-byte key from any 3-share subset of `shares` over GF(256) (`0x11B`) and confirm the result equals `raw_private_key_hex`.
5. For `canonical_json.json`, serialize each case's `input` to canonical UTF-8 bytes and verify exact equality with `canonical_utf8`, `canonical_hex`, and `sha256`. Note that object keys MUST sort by **Unicode code point** (Python `sort_keys=True` / UTF-8 byte order), not UTF-16 code units (JavaScript's default `Array.prototype.sort()`).
