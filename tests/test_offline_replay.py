import hashlib
from pathlib import Path

import pytest

from depwitness.analyzer import find_traced_path, load_snapshot, run_analysis
from depwitness.graph_engine import build_graph, node_by_purl, witness_path


def _trace_path(trace):
    if trace is None:
        return []
    if isinstance(trace, dict):
        for key in ("path", "witness_path", "witness", "purls", "nodes"):
            value = trace.get(key)
            if value:
                return list(value)
        return []
    if isinstance(trace, (list, tuple)):
        for item in trace:
            if isinstance(item, (list, tuple)):
                return list(item)
        return list(trace)
    for attr in ("path", "witness_path", "witness", "purls", "nodes"):
        value = getattr(trace, attr, None)
        if value:
            return list(value)
    return []


def _bytes_by_name(values):
    return {Path(key).name: value for key, value in values.items()}


def _files_by_name(directory):
    return {path.name: path.read_bytes() for path in directory.iterdir() if path.is_file()}


def test_replay_twice_identical_on_synthetic(synthetic_snapshot, tmp_path):
    snapshot_path = tmp_path / "synthetic.json"
    text = synthetic_snapshot.model_dump_json(indent=2)
    snapshot_path.write_text(text, encoding="utf-8")
    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first = run_analysis(snapshot_path, first_dir)
    second = run_analysis(snapshot_path, second_dir)
    assert _bytes_by_name(first) == _bytes_by_name(second)
    first_files = _files_by_name(first_dir)
    second_files = _files_by_name(second_dir)
    assert first_files == second_files
    expected = {"coverage.csv", "risk_summary.csv", "traced_path.md"}
    assert set(first_files) == expected
    for name, first_bytes in first_files.items():
        second_bytes = second_files[name]
        assert first_bytes == second_bytes
        first_digest = hashlib.sha256(first_bytes).hexdigest()
        second_digest = hashlib.sha256(second_bytes).hexdigest()
        assert first_digest == second_digest


def test_committed_snapshot_replay_matches_reports(repo_root, tmp_path):
    snapshot_path = repo_root / "snapshot" / "enriched_snapshot.json"
    if not snapshot_path.exists():
        pytest.skip("frozen snapshot not present yet")
    out_dir = tmp_path / "replay"
    run_analysis(snapshot_path, out_dir)
    assert (out_dir / "coverage.csv").read_bytes() == (
        repo_root / "report" / "coverage.csv"
    ).read_bytes()
    assert (out_dir / "risk_summary.csv").read_bytes() == (
        repo_root / "report" / "risk_summary.csv"
    ).read_bytes()
    assert (out_dir / "traced_path.md").read_bytes() == (
        repo_root / "report" / "traced_path.md"
    ).read_bytes()


def test_analyzer_has_no_network_imports(repo_root):
    analyzer_path = repo_root / "src" / "depwitness" / "analyzer.py"
    text = analyzer_path.read_text(encoding="utf-8")
    assert "httpx" not in text
    assert "urllib" not in text
    assert "collector" not in text


def test_real_traced_path_verifies(repo_root):
    snapshot_path = repo_root / "snapshot" / "enriched_snapshot.json"
    if not snapshot_path.exists():
        pytest.skip("frozen snapshot not present yet")
    snapshot = load_snapshot(snapshot_path)
    trace = find_traced_path(snapshot)
    assert trace is not None
    path = _trace_path(trace)
    assert path
    graph = build_graph(snapshot.packages, snapshot.edges)
    assert witness_path(graph, path[0], path[-1]) == path
    nodes = node_by_purl(snapshot.packages)
    target = nodes[path[-1]]
    assert target.depth >= 2
    osv = getattr(target, "osv", None)
    canonical_ids = getattr(osv, "canonical_ids", []) if osv is not None else []
    scorecard = getattr(target, "scorecard", None)
    score = getattr(scorecard, "score", None) if scorecard is not None else None
    osv_flagged = bool(canonical_ids)
    low_score = score is not None and float(score) < 6
    assert osv_flagged or low_score
