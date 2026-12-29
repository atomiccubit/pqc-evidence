# Atomic Cubit PQC Evidence

**Check the recorded answers and see what a TLS upgrade adds in bytes.**

One Python command checks 1,114 recorded response digests against public NIST examples, analyzes 960 local TLS 1.3 handshakes and compares the observed change with a second published experiment. No third-party Python packages, private keys or running TLS service are needed.

```sh
python3 -I -B verify.py --strict --fetch --check-lab
```

**What did the hybrid exchange add?** On 18 December, moving from X25519 to X25519MLKEM768 added 2,264 bytes to the median handshake under both authentication profiles. The [external experiment](https://github.com/Danix29/pq-tls-lab/blob/563a305c1637e63b14e5d8799c6cf41562ae9d5e/README.md) found exactly that increase with ML-DSA-87 and one byte more with P-256. Both used OpenSSL.

[See the global PQC comparison](GLOBAL_COMPARISON.md) for the four reference rows, the variation across 240 pairs and migration priorities in ten regions. The comparison concerns handshake size. It does not verify the original executable, provide certification or establish a performance advantage.

## Run from the repository root

Use Python 3.11 or later. The default audit is offline. Add `--check-lab` to fetch the pinned external TLS table. Use these commands to separate the offline audit, NIST comparison and regression tests.

```sh
python3 -I -B verify.py
python3 -I -B verify.py --fetch
python3 -I -B test_verify.py
```

On Windows, use `python` or `py -3` in place of `python3`. The first command checks file hashes, case counts, source references, TLS block coverage and byte totals. It prints 24 medians. The second also downloads 16 pinned public JSON files and compares each selected response digest. A successful online run ends with

```text
Verified 16 pinned inputs and 1,114 recorded result digests against expected values.
```

For an air-gapped comparison, replace `--fetch` with `--vectors /path/to/gen-val/json-files` using unchanged bytes from [the pinned NIST snapshot](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files). Use `--strict` on a clean checkout or extracted archive to reject additional files, directories and symbolic links. Git metadata in the root .git directory is excluded. Download files and vector caches belong outside the checkout.

## What changes on the wire?

Median total TLS bytes on 18 December 2026, 40 trials per cell.

| Key exchange | P-256 authentication | ML-DSA-87 authentication |
|---|---:|---:|
| X25519 | 968 | 12,606 |
| X25519MLKEM768 | 3,232 | 14,870 |
| secp384r1 | 1,098 | 12,736 |
| SecP384r1MLKEM1024 | 4,226 | 15,864 |

With P-256 authentication, switching from X25519 to X25519MLKEM768 added 2,264 bytes in this run. The difference between those medians was also 2,264 bytes with ML-DSA-87 authentication. For the P-384 pair the difference was 3,128 bytes in each column.

Each of 40 blocks per date contains all eight profiles. The 3 and 4 December 2026 runs used OpenSSL 3.5.9 and the 18 December run used 3.5.10. The experiment counted bytes in both directions from ClientHello through Finished using memory BIOs. Certificate encoding can vary. Compare within each run. The audit reads the recorded trials and opens no TLS test sessions. These figures exclude packet overhead and do not measure latency.

## Evidence snapshot of 19 December 2026

| Recorded scope | Matches | Coverage |
|---|---:|---|
| ML-KEM-768 | 97 | 25 key generation, 25 encapsulation, 27 expanded-key decapsulation, 10 checks for each key type |
| Additional seed-based ML-KEM-768 harness | 15 | Keys reconstructed by the test driver |
| SHA3-256 and SHA3-512 | 239 | 152 and 87 byte-oriented cases |
| SHAKE128 and SHAKE256 | 758 | 506 and 252 byte-oriented cases |
| SHA3 large data | 5 of 8 | Three unrun cases below |

Of 6,070 ledger rows, 1,114 contain matching digests, 3 were not run and 4,953 were excluded. Exclusions apply first to partial-byte inputs (3,862), then partial-byte outputs (1,091). The unrun large-data cases are SHA3-256 at 8 GiB and SHA3-512 at 4 and 8 GiB. Other ML-KEM parameter sets fall outside this selection.

- [cases.csv](cases.csv) identifies records by dataset, group and case ID. Each observed digest covers a complete response object including tcId, serialized with Python json.dumps, sorted keys, compact separators and UTF-8. Each Monte Carlo chain counts once.
- [sources.csv](sources.csv) specifies the upstream paths and SHA-256 digests. The verifier constrains downloads to the pinned dataset paths.
- [tls.csv](tls.csv) contains the date, OpenSSL version, block, order, profile and directional byte totals.

The recorded Rust build used RustCrypto ml-kem 0.2.3 and sha3 0.10.9. The verifier compares recorded digests with public expected responses. Anyone can generate the same digests from those answers. The original executable and its execution history cannot be authenticated from these files. The separate TLS experiment used OpenSSL. This project makes no claim of [NIST validation](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program), production suitability or complete algorithm coverage.

## Authentication and downloads

The verifier has no login or token store. It reads local files by default.
The authentication column in tls.csv identifies the signature profile used
in each historical experiment. The verifier groups those rows without
opening a TLS session or loading a certificate or private key.

With --fetch, verify.py checks the 16 source paths against a pinned NIST
revision before requesting public files over HTTPS. With --check-lab,
it downloads a public report from a pinned revision. Neither request adds
credentials. Both paths check SHA-256 before parsing. Use --vectors with a
local copy and omit --check-lab to compare inputs offline.

GitHub Actions grants read-only access to repository contents and disables
credential persistence after checkout. The workflow passes no token to Python.

## Citation and reuse

For the verifier, cite [PQC Evidence v0.1.1](https://github.com/atomiccubit/pqc-evidence/releases/tag/v0.1.1) using [CITATION.cff](CITATION.cff).

Cite the original evidence snapshot as Atomic Cubit India
Private Limited (2026), *Atomic Cubit PQC Evidence*, v0.1.0, Hyderabad, India.
[Download the original release](https://github.com/atomiccubit/pqc-evidence/releases/tag/v0.1.0).

In v0.1.1 the final CSV column, `publisher`, identifies the publisher of the compilation.
Upstream sources retain their own attribution. Readers using positional
columns should allow for this additional field.

## Reuse and reporting

Original software is [MIT licensed](LICENSE). Original documentation and data are [CC BY 4.0](LICENSE-DATA). See [scope and attribution](NOTICE.md), [contribution instructions](CONTRIBUTING.md) and [private reporting guidance](SECURITY.md). The included manifest detects accidental changes. Verify the distribution against a trusted external checksum or signed tag before relying on its origin.
