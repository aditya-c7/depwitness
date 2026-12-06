# depwitness

[![verify-replay](https://github.com/aditya-c7/depwitness/actions/workflows/verify-replay.yml/badge.svg)](https://github.com/aditya-c7/depwitness/actions/workflows/verify-replay.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aditya-c7/depwitness/badge)](https://api.scorecard.dev/projects/github.com/aditya-c7/depwitness)

depwitness collects Syft, deps.dev, OpenSSF Scorecard, and OSV data for one pinned npm release and freezes the result as a hashed snapshot. An offline analyzer then writes coverage, risk, and traced-path reports from that snapshot alone, with no network calls.

Milestone 1 sample: `express@4.21.2` only, pinned in [config/targets.json](config/targets.json). All counts below describe this one release, not the npm ecosystem.

Two SBOM comparisons are reported separately. Do not merge them:

- Saved npm lockfile vs. Syft SBOM: 69 of 69 package versions matched. Evidence: [targets/npm/express-4.21.2/package-lock.json](targets/npm/express-4.21.2/package-lock.json) and [snapshot/sboms/express-4.21.2.cdx.json](snapshot/sboms/express-4.21.2.cdx.json). This says Syft read the saved lockfile completely.
- deps.dev graph vs. Syft SBOM: 65 of 72 exact package versions matched. This says the deps.dev resolved graph and the lockfile resolved by npm today are not the same set (see [Coverage](#coverage)).

## Tools used

| Tool | Version | Note |
| --- | --- | --- |
| Git | 2.55.0.windows.2 | present |
| Python | 3.12.6 | present |
| Syft | 1.57.2 | installed locally (see below) |
| Node.js | v24.18.0 | present |
| npm | 11.16.0 | present |
| Docker | not installed | blocker for the GUAC milestone |
| httpx | 0.28.1 | collector HTTP client |
| pydantic | 2.12.5 | snapshot schemas |
| networkx | 3.6.1 | graph depths and witness paths |
| typer | 0.24.1 | CLI |

Syft was not initially installed. The official Windows release zip was downloaded to `.tools/` and its SHA-256 matched `syft_1.57.2_checksums.txt`:

```text
0a10e03ffd124c304fd7e7491262dba2e5f68eb12378b106d7525146675b2e3a
```

## Commands run

```text
git --version
python --version
node --version
npm --version
.\.tools\syft.exe version
python -m pip install -e .
depwitness collect
depwitness analyze
depwitness analyze
depwitness verify
python -m pytest -q
ruff check src tests
```

`depwitness collect` ran `npm install` for the pinned target, generated the CycloneDX SBOM with Syft, and queried these endpoints:

```text
GET  https://api.deps.dev/v3/systems/NPM/packages/{name}/versions/{version}:dependencies
GET  https://api.deps.dev/v3/systems/NPM/packages/{name}/versions/{version}
GET  https://api.scorecard.dev/projects/github.com/{owner}/{repo}
POST https://api.osv.dev/v1/querybatch
GET  https://api.osv.dev/v1/vulns/{id}
```

The second deps.dev call gets the source repo of each package. Scorecard is queried once per distinct mapped repo. OSV `querybatch` uses versioned purls only, in chunks of 50, and full vuln records are fetched for matches only.

No collection request failed during the frozen run (`failures: 0` in [snapshot/enriched_snapshot.json](snapshot/enriched_snapshot.json)). Data that a service does not have is recorded as missing, not as zero. See [Missing data accounting](#missing-data-accounting).

## Coverage

Source: [report/coverage.csv](report/coverage.csv). Counts include the root node and deduplicate packages by purl, so a package reached through several paths counts once.

| Metric | Value |
| --- | --- |
| Packages | 72 |
| Mapped to a GitHub repo | 72 |
| Distinct repos | 71 |
| Scored | 56 |
| Score zero | 0 |
| Unmapped repo | 0 |
| No Scorecard data | 16 |
| Scorecard API error | 0 |
| OSV flagged packages | 3 |
| Canonical OSV advisories | 8 |
| In Syft SBOM | 65 |
| Only in deps.dev | 7 |

All 72 packages mapped to a GitHub repo. The 16 packages with no Scorecard data had a mapped repo and received an HTTP 404 from the Scorecard API. No package had a Scorecard aggregate score of 0 in this sample.

SBOM comparison against the deps.dev graph (`sbom_coverage` in [snapshot/enriched_snapshot.json](snapshot/enriched_snapshot.json)). The local scan root package `depwitness-target@0.0.0` is excluded from this comparison.

| Metric | Value |
| --- | --- |
| Syft packages | 69 |
| deps.dev packages | 72 |
| In both | 65 |
| Only in deps.dev | 7 |
| Only in Syft | 4 |

Only in deps.dev:

```text
async-function@1.0.0
async-generator-function@1.0.0
encodeurl@1.0.2
encodeurl@2.0.1
generator-function@2.0.1
get-intrinsic@1.3.1
object-inspect@1.13.4
```

Only in Syft:

```text
encodeurl@1.0.4
encodeurl@2.0.3
get-intrinsic@1.3.0
object-inspect@1.14.0
```

The seven only-in-deps.dev entries are four version differences and three dependencies introduced by `get-intrinsic@1.3.1` in the deps.dev graph:

- Version differences (deps.dev version, then the version in the lockfile and Syft SBOM): `encodeurl@1.0.2` vs. `encodeurl@1.0.4`, `encodeurl@2.0.1` vs. `encodeurl@2.0.3`, `get-intrinsic@1.3.1` vs. `get-intrinsic@1.3.0`, `object-inspect@1.13.4` vs. `object-inspect@1.14.0`. These four are also the whole only-in-Syft group above, at different versions.
- Introduced by `pkg:npm/get-intrinsic@1.3.1`: `async-function@1.0.0`, `async-generator-function@1.0.0`, `generator-function@2.0.1`. In the deps.dev graph these three are reachable only from `get-intrinsic@1.3.1`, and they have no counterpart in the saved lockfile or the Syft SBOM.

## Risk summary

Source: [report/risk_summary.csv](report/risk_summary.csv). Depth 1 means a direct dependency of the root. Depth 2 or more means transitive. A package counts as low scoring when its Scorecard state is SCORED or SCORE_ZERO and the score is below the threshold. Missing states never count as low.

| Metric | Value |
| --- | --- |
| Root | pkg:npm/express@4.21.2 |
| Root Scorecard state | SCORED |
| Root Scorecard score | 8.9 |
| Direct packages | 31 |
| Transitive packages | 40 |
| Direct OSV flagged | 3 |
| Transitive OSV flagged | 0 |

| Score below | Direct low | Transitive low |
| --- | --- | --- |
| 5 | 9 | 13 |
| 6 | 11 | 20 |

Raising the cutoff from below 5 to below 6 moves the transitive count from 13 of 40 to 20 of 40 for this release. Threshold choice changes the conclusion, so both cutoffs are reported.

OSV flagged packages. Canonical ids collapse GHSA and CVE aliases to one entry per advisory.

- `pkg:npm/body-parser@1.20.3` (depth 1): CVE-2026-111181, CVE-2026-12590
- `pkg:npm/path-to-regexp@0.1.12` (depth 1): CVE-2024-45296
- `pkg:npm/qs@6.13.0` (depth 1): CVE-2025-15284, CVE-2026-110816, CVE-2026-2391, CVE-2026-82417, CVE-2026-8723

All three OSV-flagged packages in this sample are direct dependencies. No transitive package had an OSV advisory.

## Traced path

Source: [report/traced_path.md](report/traced_path.md). The root scores 8.9, yet one of its transitive dependencies scores 2.0.

```text
pkg:npm/express@4.21.2 (expressjs/express, SCORED 8.9)
  -> pkg:npm/on-finished@2.4.1 (jshttp/on-finished, SCORED 7.1)
  -> pkg:npm/ee-first@1.1.1 (jonathanong/ee-first, SCORED 2)
```

`ee-first@1.1.1` is at depth 2 and has no OSV advisory. It is the lowest-scoring transitive package under 5, which is why the analyzer selected it as the traced path.

## Missing data accounting

Scorecard states are kept distinct in the schema: `SCORED`, `SCORE_ZERO`, `UNMAPPED_REPO`, `NO_SCORECARD_DATA`, `API_ERROR`.

- `SCORED` 56 packages: aggregate score present and non-zero.
- `SCORE_ZERO` 0 packages: aggregate score present and exactly 0. This state validates only with score 0. `SCORED` with score 0 is rejected by the schema.
- `UNMAPPED_REPO` 0 packages: deps.dev returned no source repo.
- `NO_SCORECARD_DATA` 16 packages: repo mapped, Scorecard API returned 404. The distinct repos are listed in the snapshot.
- `API_ERROR` 0 packages: request failed after retries.

Root Scorecard record:

```text
repo:   expressjs/express
commit: 43fca52d28a422c8be48fd489cbd4f2d6152bab6
date:   2026-11-30T21:19:19Z
score:  8.9
```

## Frozen snapshot and replay

[snapshot/manifest.json](snapshot/manifest.json) records SHA-256 hashes and byte sizes for 158 files: 154 raw API responses under `snapshot/raw/`, the CycloneDX SBOM, the scan input (`package.json` and `package-lock.json`), and [snapshot/enriched_snapshot.json](snapshot/enriched_snapshot.json). Two raw OSV vuln records contained upstream em dash characters in description text. Those 11 characters were replaced with hyphens before hashing, and the manifest hashes match the committed files.

Offline replay was run twice. Both runs produced identical SHA-256 hashes:

```text
coverage.csv:     649b15116e77e167c2bbc78b8653ca194e16b75202c8b3146b51854c25e0ce0d
risk_summary.csv: 255a08ce490049b124a19321915a41a56b013798060012e5f68f7f6091153847
traced_path.md:   c3d6c5d7a86a573ffbacde039d340993a326020d852dddc824b1f62f470ff0f8
```

`depwitness verify` checks every manifest hash, replays the analysis twice, and compares the result with the committed reports in `report/`. Tests: 19 passed (`python -m pytest -q`), covering zero versus missing scores, diamond deduplication, a cyclic graph, OSV alias deduplication, and deterministic replay of the committed snapshot.

Replay a fresh checkout with:

```text
python -m pip install -e ".[dev]"
depwitness verify
python -m pytest -q
```

## Layout

```text
config/targets.json             pinned targets (express 4.21.2)
targets/npm/express-4.21.2/     saved scan input (package.json, package-lock.json)
snapshot/sboms/                 Syft CycloneDX output
snapshot/raw/                   frozen deps.dev, Scorecard, and OSV responses
snapshot/enriched_snapshot.json normalized graph with explicit missing states
snapshot/manifest.json          SHA-256 for every frozen file
report/                         coverage.csv, risk_summary.csv, traced_path.md
src/depwitness/                 schemas, sbom, collector, graph engine, analyzer, cli
tests/                          missingness, dedup and cycles, OSV dedup, offline replay
```

## Scope and next milestones

This is a pilot sample of one pinned release. Conclusions above apply to `express@4.21.2` as collected on 2026-12-06 and must not be read as ecosystem-wide rates.

Next milestones: six pinned releases across npm, PyPI, and Cargo; SPDX output and sensitivity analysis; local GUAC ingestion with GraphQL reconciliation (Docker required, currently missing); expanded GitHub Actions checks. If Go is selected instead of Cargo, it will use a separate Go module resolver with its methodology documented in this README.

License: [Apache-2.0](LICENSE). See [SECURITY.md](SECURITY.md) for reporting.
