# DepWitness

A small reproducibility pilot for the OpenSSF BEAR mentorship. The December 6, 2026 run uses Syft 1.38.0, the OpenSSF Scorecard API, and the OSV batch API on three pinned public root releases.

| Root release | Dependency versions | Versions with an OSV match | Root repository Scorecard |
| --- | ---: | ---: | ---: |
| Flask 3.1.2 | 6 | 0 | 7.1 |
| Requests 2.32.5 | 4 | 0 | 7.7 |
| Express 5.1.0 | 66 | 0 | 8.9 |

## Verify the saved result

Open the [frozen December 6 snapshot](https://github.com/aditya-c7/depwitness/tree/f280aaf8c80bf599798a536f3f67c82152c84b9c) for the collector and raw JSON. Check out `pilot-2026-12-06` and run `python verify.py` from the repository root. It verifies raw-file hashes and checks the dependency, OSV, and Scorecard counts against the stored JSON. It makes no network requests.

For a new live snapshot, run `python collect.py --syft /path/to/syft --output new-snapshot` using Python 3.12, npm, and Syft 1.38.0 or a compatible release. The script uses isolated temporary install directories. npm install scripts and Python source builds are disabled. Root releases are pinned. Transitive resolution and API results can change, so use the frozen snapshot to reproduce the published table.

## What the numbers cover

Counts are distinct package versions from Syft, excluding the root. The Python scans inventoried wheel-based runtime installs on Linux. The npm scan cataloged the runtime lockfile. OSV was queried with exact versioned package URLs. A zero means no returned match in that snapshot. Root repository Scorecard scores are separate, point-in-time measurements and are not scores for the installed dependencies or for the pinned root release.

The sample demonstrates collection and replay. It does not estimate ecosystem-wide rates or package exploitability.
