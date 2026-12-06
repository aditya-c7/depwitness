from enum import Enum
from pathlib import Path
from typing import get_args

import pytest
from pydantic import ValidationError

from depwitness.schemas import (
    DependencyEdge,
    Missingness,
    OsvResult,
    OsvState,
    PackageNode,
    SbomCoverage,
    ScorecardResult,
    Snapshot,
    SnapshotMetadata,
)

repo_root = Path(__file__).resolve().parents[1]


def make_scorecard(state, score=None, repo=None, commit=None, date=None, checks=None):
    scored = state in (Missingness.SCORED, Missingness.SCORE_ZERO)
    if scored and repo is None:
        repo = "github.com/o/r"
    if scored and commit is None:
        commit = "abc"
    if scored and date is None:
        date = "2026-12-06"
    return ScorecardResult(
        state=state,
        score=score,
        repo=repo,
        commit=commit,
        date=date,
        checks=[] if checks is None else checks,
    )


def _enum_classes(annotation):
    classes = []
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        classes.append(annotation)
    for arg in get_args(annotation):
        classes.extend(_enum_classes(arg))
    return classes


def _relation_candidates(relation):
    candidates = [relation]
    if isinstance(relation, str):
        candidates.extend([relation.upper(), relation.capitalize(), relation.title()])
    wanted = str(getattr(relation, "value", relation)).lower()
    annotation = PackageNode.model_fields["relation"].annotation
    for enum_class in _enum_classes(annotation):
        for member in enum_class:
            member_value = str(member.value).lower()
            if member.name.lower() == wanted or member_value == wanted:
                candidates.append(member)
    unique = []
    for candidate in candidates:
        if candidate not in unique:
            unique.append(candidate)
    return unique


def make_node(
    name,
    version="1.0.0",
    relation="direct",
    depth=1,
    repo=None,
    scorecard=None,
    osv=None,
    in_sbom=True,
    ecosystem="npm",
    depsdev_errors=None,
    purl=None,
):
    if scorecard is None:
        scorecard = make_scorecard(Missingness.NO_SCORECARD_DATA, None)
    if osv is None:
        osv = OsvResult(state=OsvState.OK, canonical_ids=[], matched_ids=[])
    common = {
        "purl": purl or f"pkg:npm/{name}@{version}",
        "name": name,
        "version": version,
        "ecosystem": ecosystem,
        "depth": depth,
        "repo": repo,
        "scorecard": scorecard,
        "osv": osv,
        "in_sbom": in_sbom,
        "depsdev_errors": [] if depsdev_errors is None else depsdev_errors,
    }
    try:
        return PackageNode(relation=relation, **common)
    except ValidationError:
        for candidate in _relation_candidates(relation):
            try:
                return PackageNode(relation=candidate, **common)
            except ValidationError:
                continue
        raise


def _snapshot_metadata(target_purl):
    tools_options = [
        {"syft": "0.0.0", "depsdev": "0.0.0"},
        ["syft==0.0.0", "depsdev==0.0.0"],
    ]
    field = SnapshotMetadata.model_fields.get("tools")
    annotation = str(field.annotation).lower() if field is not None else ""
    if "list" in annotation or "tuple" in annotation or "set" in annotation:
        tools_options.reverse()
    last_error = None
    for tools in tools_options:
        try:
            return SnapshotMetadata(
                generated_at="2026-12-06T00:00:00Z",
                tools=tools,
                target_purls=[target_purl],
            )
        except ValidationError as exc:
            last_error = exc
    raise last_error


def synthetic_snapshot():
    root_scorecard = make_scorecard(Missingness.SCORED, 8.9, repo="github.com/expressjs/express")
    a_scorecard = make_scorecard(Missingness.SCORE_ZERO, 0)
    b_scorecard = make_scorecard(Missingness.UNMAPPED_REPO, None)
    c_scorecard = make_scorecard(Missingness.SCORED, 3.0)
    d_scorecard = make_scorecard(
        Missingness.NO_SCORECARD_DATA, None, repo="github.com/o/r", commit="abc"
    )
    c_osv = OsvResult(
        state=OsvState.OK,
        canonical_ids=["CVE-2026-0001"],
        matched_ids=["GHSA-xxxx"],
    )
    root = make_node(
        "express",
        version="4.21.2",
        relation="SELF",
        depth=0,
        repo="github.com/expressjs/express",
        scorecard=root_scorecard,
    )
    a = make_node(
        "a",
        version="1.0.0",
        relation="direct",
        depth=1,
        repo="github.com/o/r",
        scorecard=a_scorecard,
    )
    b = make_node(
        "b",
        version="1.0.0",
        relation="direct",
        depth=1,
        repo=None,
        scorecard=b_scorecard,
    )
    c = make_node(
        "c",
        version="1.0.0",
        relation="transitive",
        depth=2,
        repo="github.com/o/r",
        scorecard=c_scorecard,
        osv=c_osv,
    )
    d = make_node(
        "d",
        version="1.0.0",
        relation="transitive",
        depth=2,
        repo="github.com/o/r",
        scorecard=d_scorecard,
        in_sbom=False,
    )
    edges = [
        DependencyEdge(source=root.purl, target=a.purl, requirement="*"),
        DependencyEdge(source=root.purl, target=b.purl, requirement="*"),
        DependencyEdge(source=a.purl, target=c.purl, requirement="*"),
        DependencyEdge(source=b.purl, target=c.purl, requirement="*"),
        DependencyEdge(source=a.purl, target=d.purl, requirement="*"),
    ]
    return Snapshot(
        metadata=_snapshot_metadata(root.purl),
        packages=[root, a, b, c, d],
        edges=edges,
        failures=[],
        sbom_coverage=SbomCoverage(
            syft_packages=4,
            depsdev_packages=5,
            in_both=4,
            missing_from_sbom=[d.purl],
            extra_in_sbom=[],
        ),
    )


@pytest.fixture(name="repo_root")
def _repo_root_fixture():
    return repo_root


@pytest.fixture(name="synthetic_snapshot")
def _synthetic_snapshot_fixture():
    return synthetic_snapshot()
