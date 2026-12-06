import hashlib
import json
import platform
import re
import time
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import httpx

from depwitness.sbom import component_keys, ensure_scan_input, generate_cyclonedx, syft_version
from depwitness.schemas import (
    DependencyEdge,
    FailureRecord,
    Missingness,
    OsvResult,
    OsvState,
    PackageNode,
    SbomCoverage,
    ScorecardCheck,
    ScorecardResult,
    Snapshot,
    SnapshotMetadata,
    Target,
)


def canonical_osv_id(record: dict) -> str:
    aliases = record.get("aliases") or []
    cves = sorted(alias for alias in aliases if isinstance(alias, str) and alias.startswith("CVE-"))
    if cves:
        return cves[0]
    record_id = record.get("id")
    return str(record_id) if record_id else ""


def dedupe_osv_records(records: list[dict]) -> list[str]:
    canonical_ids: set[str] = set()
    for record in records:
        canonical_id = canonical_osv_id(record)
        if canonical_id:
            canonical_ids.add(canonical_id)
    return sorted(canonical_ids)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_name(name: str) -> str:
    return name.replace("/", "_").replace("@", "")


def _repo_slug(raw_url: object) -> str | None:
    if not isinstance(raw_url, str) or not raw_url:
        return None
    match = re.search(r"github\.com[/:]([^/\s?]+)/([^/\s?]+)", raw_url, re.IGNORECASE)
    if match is None:
        return None
    owner = match.group(1).strip()
    repo = match.group(2).strip()
    repo = repo.split("?")[0].strip()
    while repo.endswith("/"):
        repo = repo[:-1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    while repo.endswith("/"):
        repo = repo[:-1]
    if not owner or not repo:
        return None
    return f"{owner}/{repo}"


def make_purl(name: str, version: str) -> str:
    return f"pkg:npm/{quote(name, safe='/')}@{version}"


def _loads_or_none(content: bytes) -> object | None:
    if not content:
        return None
    try:
        return json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def _text_or_none(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return str(value)


def _error_to_str(error: object) -> str:
    if isinstance(error, str):
        return error
    if isinstance(error, dict):
        code = error.get("code")
        message = error.get("message")
        if code and message:
            return f"{code}: {message}"
        if message:
            return str(message)
        if code:
            return str(code)
        return json.dumps(error, sort_keys=True, default=str)
    return str(error)


def _error_strings(raw_errors: object) -> list[str]:
    if not isinstance(raw_errors, list):
        return []
    return [_error_to_str(error) for error in raw_errors]


def _save_bytes(path: Path, content: bytes, written: list[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    if path not in written:
        written.append(path)


def _relative_posix(repo_root: Path, path: Path) -> str:
    try:
        return path.relative_to(repo_root).as_posix()
    except ValueError:
        pass
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


class Collector:
    def __init__(self, client: httpx.Client) -> None:
        self.client = client

    def _request(self, method: str, url: str, json_body: object = None) -> tuple[int, bytes]:
        last_status = 0
        last_content = b""
        for attempt in range(3):
            try:
                if json_body is None:
                    response = self.client.request(method, url)
                else:
                    response = self.client.request(method, url, json=json_body)
            except httpx.HTTPError as exc:
                last_status = 0
                last_content = str(exc).encode()
                if attempt < 2:
                    time.sleep(0.5 * (2**attempt))
                continue
            last_status = int(response.status_code)
            raw_content = response.content
            if isinstance(raw_content, str):
                last_content = raw_content.encode("utf-8")
            else:
                last_content = bytes(raw_content)
            if last_status == 429 or last_status >= 500:
                if attempt < 2:
                    time.sleep(0.5 * (2**attempt))
                    continue
            return last_status, last_content
        return last_status, last_content

    def get_json(self, url: str) -> tuple[int, object | None, bytes]:
        status, content = self._request("GET", url)
        if status != 200:
            return status, None, content
        return status, _loads_or_none(content), content

    def post_json(self, url: str, body: object) -> tuple[int, object | None, bytes]:
        status, content = self._request("POST", url, json_body=body)
        if status != 200:
            return status, None, content
        return status, _loads_or_none(content), content


def collect_snapshot(
    repo_root: Path, targets: list[Target], syft_path: Path
) -> tuple[Snapshot, list[Path]]:
    raw_dir = repo_root / "snapshot" / "raw"
    sbom_dir = repo_root / "snapshot" / "sboms"
    raw_dir.mkdir(parents=True, exist_ok=True)
    sbom_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    failures: list[FailureRecord] = []
    syft_keys: set[str] = set()
    relations: dict[tuple[str, str], str] = {}
    deps_errors: dict[tuple[str, str], list[str]] = {}
    edge_triples: set[tuple[str, str, str]] = set()
    repo_by_key: dict[tuple[str, str], str | None] = {}
    target_keys = {(target.name, target.version) for target in targets}
    for target in targets:
        safe_name = _safe_name(target.name)
        target_dir = repo_root / "targets" / "npm" / f"{safe_name}-{target.version}"
        lock_path = ensure_scan_input(target_dir, target.name, target.version)
        package_path = target_dir / "package.json"
        for scan_path in (package_path, lock_path):
            if scan_path not in written:
                written.append(scan_path)
        cdx_path = sbom_dir / f"{safe_name}-{target.version}.cdx.json"
        generate_cyclonedx(syft_path, target_dir, cdx_path)
        if cdx_path not in written:
            written.append(cdx_path)
        syft_keys.update(component_keys(cdx_path))
    client_headers = {"User-Agent": "depwitness/0.1.0", "Accept": "application/json"}
    with httpx.Client(timeout=30.0, headers=client_headers) as client:
        collector = Collector(client)
        for target in targets:
            dependencies_url = (
                "https://api.deps.dev/v3/systems/NPM/packages/"
                f"{quote(target.name, safe='')}/versions/"
                f"{quote(target.version, safe='')}:dependencies"
            )
            status, parsed, content = collector.get_json(dependencies_url)
            deps_filename = f"{_safe_name(target.name)}-{target.version}-dependencies.json"
            dependencies_path = raw_dir / "depsdev" / deps_filename
            _save_bytes(dependencies_path, content, written)
            if (
                status != 200
                or not isinstance(parsed, dict)
                or not isinstance(parsed.get("nodes"), list)
            ):
                failures.append(
                    FailureRecord(
                        endpoint=dependencies_url,
                        package=f"{target.name}@{target.version}",
                        status=status,
                        detail="deps.dev dependencies request failed",
                    )
                )
                raise RuntimeError(
                    f"deps.dev dependencies request failed for {target.name}@{target.version}"
                )
            nodes_raw = parsed.get("nodes")
            if not isinstance(nodes_raw, list):
                nodes_raw = []
            edges_raw = parsed.get("edges")
            if not isinstance(edges_raw, list):
                edges_raw = []
            purl_by_index: list[str | None] = []
            for node in nodes_raw:
                if not isinstance(node, dict):
                    purl_by_index.append(None)
                    continue
                version_key = node.get("versionKey")
                if not isinstance(version_key, dict):
                    purl_by_index.append(None)
                    continue
                node_name = version_key.get("name")
                node_version = version_key.get("version")
                if not isinstance(node_name, str) or not node_name:
                    purl_by_index.append(None)
                    continue
                if not isinstance(node_version, str) or not node_version:
                    purl_by_index.append(None)
                    continue
                purl_by_index.append(make_purl(node_name, node_version))
                key = (node_name, node_version)
                if key in relations:
                    if key in target_keys:
                        relations[key] = "SELF"
                    continue
                if key in target_keys:
                    relation_value = "SELF"
                else:
                    relation_raw = node.get("relation")
                    if isinstance(relation_raw, str) and relation_raw:
                        relation_value = relation_raw
                    else:
                        relation_value = "INDIRECT"
                relations[key] = relation_value
                deps_errors[key] = _error_strings(node.get("errors"))
            for edge in edges_raw:
                if not isinstance(edge, dict):
                    continue
                from_node = edge.get("fromNode")
                to_node = edge.get("toNode")
                if not isinstance(from_node, int) or isinstance(from_node, bool):
                    continue
                if not isinstance(to_node, int) or isinstance(to_node, bool):
                    continue
                if from_node < 0 or to_node < 0:
                    continue
                if from_node >= len(purl_by_index) or to_node >= len(purl_by_index):
                    continue
                source_purl = purl_by_index[from_node]
                edge_target_purl = purl_by_index[to_node]
                if source_purl is None or edge_target_purl is None:
                    continue
                requirement_raw = edge.get("requirement")
                if isinstance(requirement_raw, str):
                    requirement_value = requirement_raw
                elif requirement_raw is None:
                    requirement_value = ""
                else:
                    requirement_value = json.dumps(requirement_raw, sort_keys=True, default=str)
                edge_triples.add((source_purl, edge_target_purl, requirement_value))
        for node_name, node_version in sorted(relations.keys()):
            version_url = (
                "https://api.deps.dev/v3/systems/NPM/packages/"
                f"{quote(node_name, safe='')}/versions/{quote(node_version, safe='')}"
            )
            version_status, version_parsed, version_content = collector.get_json(version_url)
            version_filename = f"{_safe_name(node_name)}-{node_version}.json"
            version_path = raw_dir / "depsdev" / version_filename
            _save_bytes(version_path, version_content, written)
            found_repo: str | None = None
            if version_status != 200 or not isinstance(version_parsed, dict):
                failures.append(
                    FailureRecord(
                        endpoint=version_url,
                        package=f"{node_name}@{node_version}",
                        status=version_status,
                        detail="deps.dev version request failed",
                    )
                )
            else:
                links = version_parsed.get("links")
                if isinstance(links, list):
                    for link in links:
                        if not isinstance(link, dict):
                            continue
                        if link.get("label") != "SOURCE_REPO":
                            continue
                        found_repo = _repo_slug(link.get("url"))
                        if found_repo is not None:
                            break
                if found_repo is None:
                    related_projects = version_parsed.get("relatedProjects")
                    if isinstance(related_projects, list):
                        for project in related_projects:
                            if not isinstance(project, dict):
                                continue
                            if project.get("relationType") != "SOURCE_REPO":
                                continue
                            project_key = project.get("projectKey")
                            if not isinstance(project_key, dict):
                                continue
                            found_repo = _repo_slug(project_key.get("id"))
                            if found_repo is not None:
                                break
            repo_by_key[(node_name, node_version)] = found_repo
        all_purls = [make_purl(name, version) for name, version in relations]
        adjacency: dict[str, set[str]] = {}
        for purl_value in all_purls:
            adjacency[purl_value] = set()
        for source_value, target_value, _requirement_value in edge_triples:
            adjacency.setdefault(source_value, set()).add(target_value)
            adjacency.setdefault(target_value, set())
        depths: dict[str, int] = {purl_value: -1 for purl_value in all_purls}
        queue: deque[str] = deque()
        root_purls: list[str] = []
        for target in targets:
            target_purl_value = target.purl
            if target_purl_value in depths and target_purl_value not in root_purls:
                root_purls.append(target_purl_value)
        for root_purl_value in root_purls:
            depths[root_purl_value] = 0
            queue.append(root_purl_value)
        while queue:
            current_purl = queue.popleft()
            for neighbor_purl in sorted(adjacency.get(current_purl, set())):
                if depths.get(neighbor_purl, -1) != -1:
                    continue
                depths[neighbor_purl] = depths[current_purl] + 1
                queue.append(neighbor_purl)
        distinct_repos = sorted(
            {repo_value for repo_value in repo_by_key.values() if repo_value is not None}
        )
        scorecard_by_repo: dict[str, ScorecardResult] = {}
        for repo_value in distinct_repos:
            scorecard_url = f"https://api.scorecard.dev/projects/github.com/{repo_value}"
            score_status, score_parsed, score_content = collector.get_json(scorecard_url)
            scorecard_filename = f"{repo_value.replace('/', '_')}.json"
            scorecard_path = raw_dir / "scorecard" / scorecard_filename
            _save_bytes(scorecard_path, score_content, written)
            if score_status == 200 and isinstance(score_parsed, dict) and "score" in score_parsed:
                try:
                    numeric_score = float(score_parsed.get("score"))
                except (TypeError, ValueError):
                    failures.append(
                        FailureRecord(
                            endpoint=scorecard_url,
                            package=repo_value,
                            status=score_status,
                            detail="scorecard request failed",
                        )
                    )
                    scorecard_by_repo[repo_value] = ScorecardResult(
                        state=Missingness.API_ERROR,
                        score=None,
                        repo=repo_value,
                        commit=None,
                        date=None,
                        checks=[],
                    )
                    continue
                repo_data = score_parsed.get("repo")
                commit_value = repo_data.get("commit") if isinstance(repo_data, dict) else None
                checks_value: list[ScorecardCheck] = []
                checks_raw = score_parsed.get("checks")
                if isinstance(checks_raw, list):
                    for check_entry in checks_raw:
                        if not isinstance(check_entry, dict):
                            continue
                        check_name = check_entry.get("name")
                        check_score = check_entry.get("score")
                        if check_name is None or check_score is None:
                            continue
                        try:
                            parsed_check_score = int(check_score)
                        except (TypeError, ValueError):
                            continue
                        checks_value.append(
                            ScorecardCheck(name=str(check_name), score=parsed_check_score)
                        )
                state_value = Missingness.SCORED if numeric_score != 0 else Missingness.SCORE_ZERO
                scorecard_by_repo[repo_value] = ScorecardResult(
                    state=state_value,
                    score=numeric_score,
                    repo=repo_value,
                    commit=_text_or_none(commit_value),
                    date=_text_or_none(score_parsed.get("date")),
                    checks=checks_value,
                )
            elif score_status == 404:
                scorecard_by_repo[repo_value] = ScorecardResult(
                    state=Missingness.NO_SCORECARD_DATA,
                    score=None,
                    repo=repo_value,
                    commit=None,
                    date=None,
                    checks=[],
                )
            else:
                failures.append(
                    FailureRecord(
                        endpoint=scorecard_url,
                        package=repo_value,
                        status=score_status,
                        detail="scorecard request failed",
                    )
                )
                scorecard_by_repo[repo_value] = ScorecardResult(
                    state=Missingness.API_ERROR,
                    score=None,
                    repo=repo_value,
                    commit=None,
                    date=None,
                    checks=[],
                )
        sorted_purls = sorted(all_purls)
        matched_by_purl: dict[str, list[str]] = {}
        osv_error_purls: set[str] = set()
        distinct_matched_ids: set[str] = set()
        osv_url = "https://api.osv.dev/v1/querybatch"
        for start_index in range(0, len(sorted_purls), 50):
            chunk_index = start_index // 50
            chunk_purls = sorted_purls[start_index : start_index + 50]
            request_body = {
                "queries": [{"package": {"purl": purl_value}} for purl_value in chunk_purls]
            }
            osv_status, osv_parsed, osv_content = collector.post_json(osv_url, request_body)
            osv_path = raw_dir / "osv" / f"querybatch-{chunk_index}.json"
            _save_bytes(osv_path, osv_content, written)
            if (
                osv_status != 200
                or not isinstance(osv_parsed, dict)
                or not isinstance(osv_parsed.get("results"), list)
            ):
                failures.append(
                    FailureRecord(
                        endpoint=osv_url,
                        package=None,
                        status=osv_status,
                        detail="osv querybatch request failed",
                    )
                )
                osv_error_purls.update(chunk_purls)
                continue
            osv_results = osv_parsed.get("results")
            if not isinstance(osv_results, list):
                osv_results = []
            for result_index, purl_value in enumerate(chunk_purls):
                if result_index >= len(osv_results):
                    osv_error_purls.add(purl_value)
                    continue
                result_entry = osv_results[result_index]
                if not isinstance(result_entry, dict):
                    osv_error_purls.add(purl_value)
                    continue
                vulns_raw = result_entry.get("vulns")
                if not isinstance(vulns_raw, list):
                    matched_by_purl[purl_value] = []
                    continue
                package_matched_ids: list[str] = []
                for vuln_entry in vulns_raw:
                    if not isinstance(vuln_entry, dict):
                        continue
                    vuln_id = vuln_entry.get("id")
                    if isinstance(vuln_id, str) and vuln_id:
                        package_matched_ids.append(vuln_id)
                        distinct_matched_ids.add(vuln_id)
                matched_by_purl[purl_value] = package_matched_ids
        canonical_by_id: dict[str, str] = {}
        for vuln_id in sorted(distinct_matched_ids):
            vuln_url = f"https://api.osv.dev/v1/vulns/{quote(vuln_id, safe='')}"
            vuln_status, vuln_parsed, vuln_content = collector.get_json(vuln_url)
            vuln_path = raw_dir / "osv" / "vulns" / f"{vuln_id}.json"
            _save_bytes(vuln_path, vuln_content, written)
            if vuln_status != 200 or not isinstance(vuln_parsed, dict):
                failures.append(
                    FailureRecord(
                        endpoint=vuln_url,
                        package=vuln_id,
                        status=vuln_status,
                        detail="osv vuln request failed",
                    )
                )
                canonical_by_id[vuln_id] = vuln_id
                continue
            canonical_value = canonical_osv_id(vuln_parsed)
            canonical_by_id[vuln_id] = canonical_value if canonical_value else vuln_id
        sorted_node_keys = sorted(relations.keys(), key=lambda item: make_purl(item[0], item[1]))
        package_nodes: list[PackageNode] = []
        for node_name, node_version in sorted_node_keys:
            purl_value = make_purl(node_name, node_version)
            repo_value = repo_by_key.get((node_name, node_version))
            if repo_value is None:
                scorecard_value = ScorecardResult(
                    state=Missingness.UNMAPPED_REPO,
                    score=None,
                    repo=None,
                    commit=None,
                    date=None,
                    checks=[],
                )
            else:
                scorecard_value = scorecard_by_repo[repo_value]
            if purl_value in osv_error_purls:
                osv_value = OsvResult(state=OsvState.API_ERROR, canonical_ids=[], matched_ids=[])
            else:
                package_matched_ids = matched_by_purl.get(purl_value, [])
                canonical_package_ids = sorted(
                    {
                        canonical_by_id.get(matched_id, matched_id)
                        for matched_id in package_matched_ids
                    }
                )
                osv_value = OsvResult(
                    state=OsvState.OK,
                    canonical_ids=canonical_package_ids,
                    matched_ids=list(package_matched_ids),
                )
            package_nodes.append(
                PackageNode(
                    purl=purl_value,
                    name=node_name,
                    version=node_version,
                    ecosystem="npm",
                    relation=relations[(node_name, node_version)],
                    depth=depths.get(purl_value, -1),
                    repo=repo_value,
                    scorecard=scorecard_value,
                    osv=osv_value,
                    in_sbom=f"{node_name.lower()}@{node_version}" in syft_keys,
                    depsdev_errors=list(deps_errors.get((node_name, node_version), [])),
                )
            )
        package_edges = [
            DependencyEdge(
                source=source_value,
                target=target_value,
                requirement=requirement_value,
            )
            for source_value, target_value, requirement_value in sorted(edge_triples)
        ]
        sorted_failures = sorted(
            failures, key=lambda failure: (failure.endpoint, failure.package or "")
        )
        depsdev_keys = {
            f"{node_name.lower()}@{node_version}" for node_name, node_version in relations
        }
        coverage_value = SbomCoverage(
            syft_packages=len(syft_keys),
            depsdev_packages=len(depsdev_keys),
            in_both=len(depsdev_keys & syft_keys),
            missing_from_sbom=sorted(depsdev_keys - syft_keys),
            extra_in_sbom=sorted(syft_keys - depsdev_keys),
        )
        generated_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        tools_value = {
            "syft": syft_version(syft_path),
            "python": platform.python_version(),
            "httpx": httpx.__version__,
        }
        metadata_value = SnapshotMetadata(
            generated_at=generated_at,
            tools=tools_value,
            target_purls=[target.purl for target in targets],
        )
        snapshot_value = Snapshot(
            metadata=metadata_value,
            packages=package_nodes,
            edges=package_edges,
            failures=sorted_failures,
            sbom_coverage=coverage_value,
        )
        return snapshot_value, written


def write_snapshot_and_manifest(
    repo_root: Path, snapshot: Snapshot, extra_paths: list[Path]
) -> Path:
    snapshot_dir = repo_root / "snapshot"
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    enriched_path = snapshot_dir / "enriched_snapshot.json"
    enriched_text = snapshot.model_dump_json(indent=2)
    if not enriched_text.endswith("\n"):
        enriched_text += "\n"
    enriched_path.write_text(enriched_text, encoding="utf-8", newline="\n")
    manifest_path = snapshot_dir / "manifest.json"
    path_by_relative: dict[str, Path] = {}
    for candidate_path in list(extra_paths) + [enriched_path]:
        relative_path = _relative_posix(repo_root, candidate_path)
        if relative_path == "snapshot/manifest.json":
            continue
        if relative_path not in path_by_relative:
            path_by_relative[relative_path] = candidate_path
    manifest_files: list[dict[str, object]] = []
    for relative_path in sorted(path_by_relative):
        selected_path = path_by_relative[relative_path]
        manifest_files.append(
            {
                "path": relative_path,
                "sha256": sha256_file(selected_path),
                "bytes": selected_path.stat().st_size,
            }
        )
    manifest_data: dict[str, object] = {
        "generated_at": snapshot.metadata.generated_at,
        "tools": snapshot.metadata.tools,
        "targets": snapshot.metadata.target_purls,
        "files": manifest_files,
    }
    manifest_path.write_text(
        json.dumps(manifest_data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return manifest_path
