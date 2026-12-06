import pytest
from conftest import make_scorecard
from pydantic import ValidationError

from depwitness.analyzer import coverage_rows, find_traced_path, risk_rows
from depwitness.schemas import Missingness, ScorecardResult

COVERAGE_COLUMNS = (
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
)

RISK_COLUMNS = (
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
)


def _value(row, key, columns):
    if isinstance(row, dict):
        return row[key]
    if isinstance(row, (list, tuple)):
        return row[columns.index(key)]
    return getattr(row, key)


def _count(row, key, columns):
    return int(float(_value(row, key, columns)))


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


def test_scored_zero_rejected():
    with pytest.raises(ValidationError):
        ScorecardResult(state=Missingness.SCORED, score=0)


def test_score_zero_requires_zero():
    with pytest.raises(ValidationError):
        ScorecardResult(state=Missingness.SCORE_ZERO, score=None)
    result = make_scorecard(Missingness.SCORE_ZERO, 0)
    assert result.score == 0
    assert result.state == Missingness.SCORE_ZERO


def test_missing_states_require_none_score():
    for state in (
        Missingness.UNMAPPED_REPO,
        Missingness.NO_SCORECARD_DATA,
        Missingness.API_ERROR,
    ):
        with pytest.raises(ValidationError):
            ScorecardResult(state=state, score=5)


def test_coverage_distinguishes_zero_and_missing(synthetic_snapshot):
    rows = coverage_rows(synthetic_snapshot)
    assert len(rows) == 1
    row = rows[0]
    assert _count(row, "packages", COVERAGE_COLUMNS) == 5
    assert _count(row, "mapped_repos", COVERAGE_COLUMNS) == 4
    assert _count(row, "scored", COVERAGE_COLUMNS) == 2
    assert _count(row, "score_zero", COVERAGE_COLUMNS) == 1
    assert _count(row, "unmapped_repo", COVERAGE_COLUMNS) == 1
    assert _count(row, "no_scorecard_data", COVERAGE_COLUMNS) == 1
    assert _count(row, "api_error", COVERAGE_COLUMNS) == 0
    assert _count(row, "osv_flagged_packages", COVERAGE_COLUMNS) == 1
    assert _count(row, "osv_canonical_advisories", COVERAGE_COLUMNS) == 1
    assert _count(row, "in_sbom_count", COVERAGE_COLUMNS) == 4
    assert _count(row, "missing_from_sbom_count", COVERAGE_COLUMNS) == 1


def test_risk_low_counts_zero_but_not_missing(synthetic_snapshot):
    rows = risk_rows(synthetic_snapshot)
    assert len(rows) == 1
    row = rows[0]
    assert _value(row, "root_purl", RISK_COLUMNS) == "pkg:npm/express@4.21.2"
    assert _count(row, "direct_packages", RISK_COLUMNS) == 2
    assert _count(row, "transitive_packages", RISK_COLUMNS) == 2
    assert _count(row, "direct_low_lt5", RISK_COLUMNS) == 1
    assert _count(row, "transitive_low_lt6", RISK_COLUMNS) == 1
    assert _count(row, "direct_osv_flagged", RISK_COLUMNS) == 0
    assert _count(row, "transitive_osv_flagged", RISK_COLUMNS) == 1


def test_traced_path_is_synthetic_c(synthetic_snapshot):
    path = _trace_path(find_traced_path(synthetic_snapshot))
    assert len(path) == 3
    assert path[0] == "pkg:npm/express@4.21.2"
    assert path[-1] == "pkg:npm/c@1.0.0"
