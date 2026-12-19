# Global PQC comparison

**19 December 2026 | Atomic Cubit PQC Evidence v0.1.0**

A team planning a TLS upgrade needs two different pieces of evidence. Do recorded test responses agree with published examples? How many extra bytes did a particular migration require? This project puts both checks in one Python command. Below, a second public experiment lets readers compare the observed change with a separate measurement.

## The TLS result another team can check

Hold authentication fixed and change only the key exchange from X25519 to X25519MLKEM768. The table uses total bytes sent by both endpoints. Atomic Cubit's figures are the medians of 40 trials per profile on 18 December. The external totals are the sums of the published client and server columns in [Danix29's pq-tls-lab results, pinned revision](https://github.com/Danix29/pq-tls-lab/blob/563a305c1637e63b14e5d8799c6cf41562ae9d5e/README.md). The lab's table identifies a Windows 11 run with OpenSSL 3.5.6. Atomic Cubit used OpenSSL 3.5.10 on this date.

| Authentication | Source | X25519 | Hybrid | Client increase | Server increase | Total increase |
|---|---|---:|---:|---:|---:|---:|
| P-256 | Atomic Cubit | 968 | 3,232 | 1,176 | 1,088 | **2,264** |
| P-256 | pq-tls-lab | 1,058 | 3,323 | 1,176 | 1,089 | **2,265** |
| ML-DSA-87 | Atomic Cubit | 12,606 | 14,870 | 1,176 | 1,088 | **2,264** |
| ML-DSA-87 | pq-tls-lab | 12,699 | 14,963 | 1,176 | 1,088 | **2,264** |

For example, the external ML-DSA-87 baseline is 304 client bytes plus 12,395 server bytes. Its hybrid result is 1,480 plus 13,483. Subtracting the totals gives 2,264 bytes. Both external P-256 rows use the same two client counts. The server sends 754 and 1,843 bytes respectively, accounting for the one-byte difference in the increase.

**What agrees?** The external ML-DSA-87 increase matches exactly. The P-256 increase is within one byte of the Atomic Cubit median. Absolute handshake sizes differ. The studies used related OpenSSL implementations, different builds and separate configurations. This is independent published evidence for the size increase in these profiles. The other project did not audit Atomic Cubit, and we did not rerun its experiment. Neither data set establishes a speed, security or product-quality ranking.

### Check the variation behind the medians

We also subtracted control bytes from hybrid bytes within each date, block and authentication type. This produces 240 paired changes from 480 of the 960 recorded handshakes. The other 480 belong to the P-384 comparison. A median of paired differences and a difference of medians are distinct statistics. They agree for these December 18 results.

| Authentication | Dec 3 median | Dec 4 median | Dec 18 median | Range across 120 pairs | Exactly 2,264 bytes |
|---|---:|---:|---:|---:|---:|
| P-256 | 2,264 | 2,264 | 2,264 | 2,262 to 2,266 | 52 of 120 |
| ML-DSA-87 | 2,264 | 2,264 | 2,264 | 2,264 to 2,264 | 120 of 120 |

In every pair the client increase was 1,176 bytes. The P-256 variation occurred on the server side. The external P-256 increase falls inside the observed range. The measurements count TLS bytes through handshake completion. They exclude network packet headers and do not predict latency or real-world certificate chain size.

### Reproduce the comparison

From a clean release directory, run the following with Python 3.11 or later.

```sh
python3 -I -B verify.py --strict
python3 -I -B verify.py --strict --check-lab --fetch
```

The first command works offline using the recorded [TLS rows](tls.csv) and four reference rows in [verify.py](verify.py). It prints the 24 profile medians, paired changes and differences between studies. The second additionally checks the external table against its pinned source and compares 1,114 saved digests with the 16 NIST files. Use --check-lab alone for just the external download, or --fetch alone for just the NIST downloads. Network failures leave the offline results available. The package never submits local data to either source.

## How the projects fit together

| Project | Main question | Evidence to use |
|---|---|---|
| [NIST ACVP examples](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) | Which outputs are expected for these public cases? | Public example data. Formal validation has a [separate process](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program). |
| [OpenSSL](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/) | Which TLS groups can an application configure? | Library and configuration documentation. Both measurements above use OpenSSL. |
| [Open Quantum Safe](https://openquantumsafe.org/liboqs/) | How can researchers prototype and benchmark implementations? | Library, test harness and benchmark routines. |
| [pq-tls-lab](https://github.com/Danix29/pq-tls-lab/tree/563a305c1637e63b14e5d8799c6cf41562ae9d5e) | What does a given TLS configuration send? | A runnable lab and component-level measurements for 30 combinations. |
| [Cloudflare Radar](https://blog.cloudflare.com/radar-2026-year-in-review/) | How far has hybrid key exchange spread on one large network? | Nearly 73% of human HTTPS connections to Cloudflare in its 2026 review. That denominator excludes other networks, and key exchange alone does not establish post-quantum authentication. |
| [Atomic Cubit](README.md) | Can a reviewer check stored answers and quantify the additional handshake bytes? | Immutable input references, recorded case outcomes, directional byte counts and per-block comparisons. No private build, credentials or measured application traffic are required. |

## National and regional priorities

These are selected policy signals, research initiatives and planning milestones as of the snapshot date. They have different scopes and do not measure completed national deployment or establish obligations for a particular organization.

| Region | Public initiative | What a migration team can take from it |
|---|---|---|
| [United States · NIST](https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization) | FIPS 203, 204 and 205 cover ML-KEM, ML-DSA and SLH-DSA. HQC was selected for standardization in 2025. | Track key establishment and signature coverage separately. The ledger here covers selected ML-KEM-768 and SHA3/SHAKE examples. ML-DSA-87 is a TLS authentication profile here. |
| [India · National Quantum Mission](https://www.pib.gov.in/PressReleasePage.aspx?PRID=2351031&lang=1&reg=22) | The national roadmap identifies 2029 for critical infrastructure and 2033 for enterprises. | Document baseline configurations and identify critical dependencies first. |
| [European Union · Commission](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography) | Member States should begin transition by the end of 2026 and prioritize high-risk uses by the end of 2030. | Keep a risk-based list of systems and record the scope of each pilot. |
| [United Kingdom · NCSC](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) | Planning by 2028, priority migration by 2031 and completion by 2035. | Separate discovery evidence from deployment evidence. |
| [Canada · Cyber Centre](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001) | Non-classified federal IT roadmap targets high-priority systems by 2031 and remaining systems by 2035. | Report results by system priority. |
| [Australia · ASD](https://www.cyber.gov.au/ism/2026-12/guidelines-for-cryptography) | Relevant new purchases intended for use beyond 2030 should support approved PQC by 2030. | Ask suppliers for configuration-specific test results. |
| [Singapore · CSA](https://www.csa.gov.sg/resources/publications/quantum-safe-handbook-and-quantum-readiness-index/) | A migration handbook and readiness index guide organizational planning. | Start with the assets that most need continuity and long-term protection. |
| [Japan · FSA](https://www.fsa.go.jp/singi/ai_2026/shiryou/20261216/jimukyoku_1.pdf#page=13) | Around 2035 is a planning target for covered government information systems. | Check the scope of sector guidance before setting dates. |
| [Brazil · ITI](https://www.gov.br/iti/pt-br/assuntos/noticias/iti-na-midia/enylson-camolesi-detalha-a-preparacao-da-icp-brasil-para-o-pos-quantico/) | A technical group is preparing for adoption within ICP-Brasil. | Include certificates, identity and trust chains in planning. |
| [China · National Cryptography Administration](https://oscca.gov.cn/sca/xwdt/2025-06/06/content_1061257.shtml) | A research call includes quantum-era cryptography. | Distinguish funded research priorities from deployment deadlines. |

## Using this evidence in a pilot

Record the library build, certificate type and chain, offered groups, network conditions and handshake boundary for your own system. Hold authentication constant when comparing key exchange. Measure latency and deployment compatibility separately. A match with the reference byte increase is useful context. It does not approve a system for production.
