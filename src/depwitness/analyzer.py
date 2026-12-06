from __future__ import annotations

import csv
import io
from pathlib import Path

from depwitness.graph_engine import build_graph, node_by_purl, shortest_depths, witness_path
from depwitness.schemas import Missingness, OsvState, PackageNode, Snapshot

COVERAGE_COLUMNS = [
    "ecosystem",
    "packages",
    "mapped_repos",
    "scored",
    "score_zero",
    "unmapped_repo",
    "no_scorecard_data",
    "api_error",
    "osv_flagged_packages",
    "osv_canonical_advisories",
    "in_sbom_count",
    "missing_from_sbom_count",
]

RISK_COLUMNS = [
    "ecosystem",
    "root_purl",
    "root_scorecard_state",
    "root_score",
    "direct_packages",
    "transitive_packages",
    "direct_low_lt5",
    "transitive_low_lt5",
    "direct_low_lt6",
    "transitive_low_lt6",
    "direct_osv_flagged",
    "transitive_osv_flagged",
]


def _is_root(package: PackageNode) -> bool:
    return getattr(package.relation, "value", package.relation) == "SELF"


def _is_osv_flagged(package: PackageNode) -> bool:
    return (
        package.osv is not None
        and package.osv.state == OsvState.OK
        and bool(package.osv.canonical_ids)
    )


def _is_low(package: PackageNode, threshold: float) -> bool:
    scorecard = package.scorecard
    return (
        scorecard is not None
        and scorecard.state in (Missingness.SCORED, Missingness.SCORE_ZERO)
        and scorecard.score is not None
        and scorecard.score < threshold
    )


def _state_text(package: PackageNode | None) -> str:
    if package is None or package.scorecard is None:
        return "missing"
    state = package.scorecard.state
    return state.value if hasattr(state, "value") else str(state)


def _score_text(package: PackageNode | None) -> str:
    if package is None or package.scorecard is None:
        return "missing"
    formatted = format_score(package.scorecard.score)
    return formatted if formatted else "missing"


def _osv_text(package: PackageNode | None) -> str:
    if package is None or package.osv is None or not package.osv.canonical_ids:
        return "none"
    return ", ".join(package.osv.canonical_ids)


def load_snapshot(path) -> Snapshot:
    return Snapshot.model_validate_json(Path(path).read_text(encoding="utf-8"))


def format_score(score) -> str:
    return "" if score is None else f"{score:g}"


def roots(snapshot: Snapshot) -> list[PackageNode]:
    return sorted(
        (package for package in snapshot.packages if _is_root(package)),
        key=lambda package: package.purl,
    )


def coverage_rows(snapshot: Snapshot) -> list[dict]:
    by_purl = node_by_purl(snapshot.packages)
    grouped: dict[str, list[PackageNode]] = {}
    for package in by_purl.values():
        grouped.setdefault(package.ecosystem, []).append(package)

    rows = []
    for ecosystem in sorted(grouped):
        packages = grouped[ecosystem]
        osv_ids: set[str] = set()
        for package in packages:
            if package.osv is not None and package.osv.canonical_ids:
                osv_ids.update(package.osv.canonical_ids)

        def count_state(state) -> int:
            return sum(
                1
                for package in packages
                if package.scorecard is not None and package.scorecard.state == state
            )

        in_sbom_count = sum(1 for package in packages if package.in_sbom)
        rows.append(
            {
                "ecosystem": ecosystem,
                "packages": len(packages),
                "mapped_repos": sum(1 for package in packages if package.repo is not None),
                "scored": count_state(Missingness.SCORED),
                "score_zero": count_state(Missingness.SCORE_ZERO),
                "unmapped_repo": count_state(Missingness.UNMAPPED_REPO),
                "no_scorecard_data": count_state(Missingness.NO_SCORECARD_DATA),
                "api_error": count_state(Missingness.API_ERROR),
                "osv_flagged_packages": sum(1 for package in packages if _is_osv_flagged(package)),
                "osv_canonical_advisories": len(osv_ids),
                "in_sbom_count": in_sbom_count,
                "missing_from_sbom_count": len(packages) - in_sbom_count,
            }
        )
    return rows


def risk_rows(snapshot: Snapshot) -> list[dict]:
    by_purl = node_by_purl(snapshot.packages)
    graph = build_graph(snapshot.packages, snapshot.edges)
    rows = []
    seen_roots: set[str] = set()

    for root in roots(snapshot):
        if root.purl in seen_roots:
            continue
        seen_roots.add(root.purl)
        canonical_root = by_purl.get(root.purl, root)
        depths = shortest_depths(graph, canonical_root.purl)

        direct_packages = 0
        transitive_packages = 0
        direct_low_lt5 = 0
        transitive_low_lt5 = 0
        direct_low_lt6 = 0
        transitive_low_lt6 = 0
        direct_osv_flagged = 0
        transitive_osv_flagged = 0

        for purl, depth in depths.items():
            if purl == canonical_root.purl or depth < 1:
                continue
            package = by_purl.get(purl)
            if package is None:
                continue
            if depth == 1:
                direct_packages += 1
                if _is_low(package, 5):
                    direct_low_lt5 += 1
                if _is_low(package, 6):
                    direct_low_lt6 += 1
                if _is_osv_flagged(package):
                    direct_osv_flagged += 1
            elif depth >= 2:
                transitive_packages += 1
                if _is_low(package, 5):
                    transitive_low_lt5 += 1
                if _is_low(package, 6):
                    transitive_low_lt6 += 1
                if _is_osv_flagged(package):
                    transitive_osv_flagged += 1

        rows.append(
            {
                "ecosystem": canonical_root.ecosystem,
                "root_purl": canonical_root.purl,
                "root_scorecard_state": _state_text(canonical_root),
                "root_score": format_score(
                    canonical_root.scorecard.score if canonical_root.scorecard else None
                ),
                "direct_packages": direct_packages,
                "transitive_packages": transitive_packages,
                "direct_low_lt5": direct_low_lt5,
                "transitive_low_lt5": transitive_low_lt5,
                "direct_low_lt6": direct_low_lt6,
                "transitive_low_lt6": transitive_low_lt6,
                "direct_osv_flagged": direct_osv_flagged,
                "transitive_osv_flagged": transitive_osv_flagged,
            }
        )
    return rows


def find_traced_path(snapshot: Snapshot) -> dict | None:
    by_purl = node_by_purl(snapshot.packages)
    root_list = roots(snapshot)
    root_purls = {root.purl for root in root_list}
    graph = build_graph(snapshot.packages, snapshot.edges)
    candidates = []
    seen_roots: set[str] = set()

    for root in root_list:
        if root.purl in seen_roots:
            continue
        seen_roots.add(root.purl)
        depths = shortest_depths(graph, root.purl)
        for purl, depth in depths.items():
            if depth < 2 or purl in root_purls:
                continue
            package = by_purl.get(purl)
            if package is None:
                continue
            osv_flagged = _is_osv_flagged(package)
            if not osv_flagged and not _is_low(package, 5):
                continue
            score = package.scorecard.score if package.scorecard is not None else None
            sort_key = (0 if osv_flagged else 1, score if score is not None else 999.0, purl)
            candidates.append((sort_key, root.purl, purl))

    candidates.sort(key=lambda candidate: candidate[0])
    for _, root_purl, target_purl in candidates:
        path = witness_path(graph, root_purl, target_purl)
        if path and len(path) >= 3:
            return {"root": root_purl, "target": target_purl, "path": list(path)}
    return None


def render_coverage_csv(rows) -> bytes:
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=COVERAGE_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return output.getvalue().encode("utf-8")


def render_risk_summary_csv(rows) -> bytes:
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=RISK_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return output.getvalue().encode("utf-8")


def render_traced_path_md(snapshot: Snapshot, trace) -> bytes:
    if trace is None:
        text = (
            "# Traced transitive path\n"
            "\n"
            "No transitive package with a low score or OSV advisory was found in this snapshot.\n"
        )
        return text.encode("utf-8")

    by_purl = node_by_purl(snapshot.packages)
    path = list(trace.get("path", []))
    root_purl = trace.get("root", "")
    target_purl = trace.get("target", path[-1] if path else "")
    root_package = by_purl.get(root_purl)
    target_package = by_purl.get(target_purl)

    lines = [
        "# Traced transitive path",
        "",
        f"Root: {root_purl} ({_state_text(root_package)}, score {_score_text(root_package)})",
        "",
    ]
    for index, purl in enumerate(path, start=1):
        package = by_purl.get(purl)
        lines.append(
            f"{index}. {purl} scorecard={_state_text(package)} "
            f"score={_score_text(package)} osv={_osv_text(package)}"
        )
    lines.append("")
    lines.append(f"Target depth: {max(len(path) - 1, 0)}")
    lines.append(f"Target OSV advisories: {_osv_text(target_package)}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def run_analysis(snapshot_path, out_dir) -> dict[str, bytes]:
    snapshot = load_snapshot(snapshot_path)
    outputs = {
        "coverage.csv": render_coverage_csv(coverage_rows(snapshot)),
        "risk_summary.csv": render_risk_summary_csv(risk_rows(snapshot)),
        "traced_path.md": render_traced_path_md(snapshot, find_traced_path(snapshot)),
    }
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    for filename, content in outputs.items():
        (directory / filename).write_bytes(content)
    return outputs
