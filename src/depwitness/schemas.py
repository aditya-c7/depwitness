from enum import StrEnum
from urllib.parse import quote

from pydantic import BaseModel, Field, model_validator


class Missingness(StrEnum):
    SCORED = "SCORED"
    SCORE_ZERO = "SCORE_ZERO"
    UNMAPPED_REPO = "UNMAPPED_REPO"
    NO_SCORECARD_DATA = "NO_SCORECARD_DATA"
    API_ERROR = "API_ERROR"


class OsvState(StrEnum):
    OK = "OK"
    API_ERROR = "API_ERROR"


class ScorecardCheck(BaseModel):
    name: str
    score: int


class ScorecardResult(BaseModel):
    state: Missingness
    score: float | None = None
    repo: str | None = None
    commit: str | None = None
    date: str | None = None
    checks: list[ScorecardCheck] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_score(self) -> "ScorecardResult":
        if self.state == Missingness.SCORED:
            if self.score is None or self.score == 0:
                raise ValueError("SCORED requires a non-zero score")
        elif self.state == Missingness.SCORE_ZERO:
            if self.score != 0:
                raise ValueError("SCORE_ZERO requires score == 0")
        else:
            if self.score is not None:
                raise ValueError("score must be None for this state")
        return self


class OsvResult(BaseModel):
    state: OsvState = OsvState.OK
    canonical_ids: list[str] = Field(default_factory=list)
    matched_ids: list[str] = Field(default_factory=list)


class PackageNode(BaseModel):
    purl: str
    name: str
    version: str
    ecosystem: str = "npm"
    relation: str
    depth: int
    repo: str | None = None
    scorecard: ScorecardResult
    osv: OsvResult = Field(default_factory=OsvResult)
    in_sbom: bool = False
    depsdev_errors: list[str] = Field(default_factory=list)


class DependencyEdge(BaseModel):
    source: str
    target: str
    requirement: str = ""


class FailureRecord(BaseModel):
    endpoint: str
    package: str | None = None
    status: int | None = None
    detail: str = ""


class SbomCoverage(BaseModel):
    syft_packages: int
    depsdev_packages: int
    in_both: int
    missing_from_sbom: list[str] = Field(default_factory=list)
    extra_in_sbom: list[str] = Field(default_factory=list)


class Target(BaseModel):
    ecosystem: str = "npm"
    name: str
    version: str

    @property
    def purl(self) -> str:
        return f"pkg:npm/{quote(self.name, safe='/')}@{self.version}"


class SnapshotMetadata(BaseModel):
    generated_at: str
    tools: dict[str, str] = Field(default_factory=dict)
    target_purls: list[str] = Field(default_factory=list)


class Snapshot(BaseModel):
    metadata: SnapshotMetadata
    packages: list[PackageNode]
    edges: list[DependencyEdge]
    failures: list[FailureRecord] = Field(default_factory=list)
    sbom_coverage: SbomCoverage
