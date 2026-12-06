import hashlib
import json
import tempfile
from inspect import Parameter, signature
from pathlib import Path

import httpx
import typer

from depwitness import collector as collector_module
from depwitness.analyzer import run_analysis
from depwitness.sbom import find_syft
from depwitness.schemas import Target

app = typer.Typer(
    help="depwitness: collect and replay pinned release risk snapshots",
    no_args_is_help=True,
)


def _resolve_under_root(root: Path, path: Path) -> Path:
    if path.is_absolute():
        return path
    candidate = root / path
    if candidate.exists():
        return candidate
    return path


def _manifest_entries(files: object) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    if isinstance(files, dict):
        for path, digest in sorted(files.items(), key=lambda item: str(item[0])):
            if isinstance(digest, dict):
                digest_value = digest.get("sha256") or digest.get("hash") or digest.get("digest")
            else:
                digest_value = digest
            if digest_value is not None:
                entries.append((str(path), str(digest_value)))
    elif isinstance(files, list):
        for entry in files:
            if isinstance(entry, dict):
                path_value = entry.get("path") or entry.get("file") or entry.get("name")
                digest_value = entry.get("sha256") or entry.get("hash") or entry.get("digest")
                if path_value is not None and digest_value is not None:
                    entries.append((str(path_value), str(digest_value)))
            elif isinstance(entry, (list, tuple)) and len(entry) >= 2:
                entries.append((str(entry[0]), str(entry[1])))
    return sorted(entries)


def main() -> None:
    app()


@app.command()
def collect(
    config: Path = typer.Option(Path("config/targets.json")),
    root: Path = typer.Option(Path(".")),
) -> None:
    resolved_root = root.resolve()
    config_path = _resolve_under_root(resolved_root, config)
    data = json.loads(config_path.read_text(encoding="utf-8"))
    targets = [Target.model_validate(item) for item in data]
    syft_path = find_syft(resolved_root)
    parameters: list[Parameter] = []
    try:
        parameters = list(signature(collector_module.collect_snapshot).parameters.values())
    except (AttributeError, TypeError, ValueError):
        parameters = []
    client = httpx.Client(
        timeout=30.0,
        headers={"User-Agent": "depwitness/0.1.0", "Accept": "application/json"},
    )
    try:
        arguments: tuple[object, ...] = (resolved_root, targets, syft_path)
        keyword_arguments: dict[str, object] = {}
        if len(parameters) > 3:
            fourth = parameters[3]
            if fourth.kind == Parameter.KEYWORD_ONLY:
                keyword_arguments[fourth.name] = client
            elif fourth.kind == Parameter.VAR_KEYWORD:
                keyword_arguments["client"] = client
            else:
                arguments = (resolved_root, targets, syft_path, client)
        snapshot, paths = collector_module.collect_snapshot(*arguments, **keyword_arguments)
    finally:
        client.close()
    manifest = collector_module.write_snapshot_and_manifest(resolved_root, snapshot, paths)
    print(f"targets: {len(targets)}")
    print(f"packages: {len(snapshot.packages)}")
    print(f"edges: {len(snapshot.edges)}")
    print(f"failures: {len(snapshot.failures)}")
    print(f"manifest: {manifest}")


@app.command()
def analyze(
    snapshot: Path = typer.Option(Path("snapshot/enriched_snapshot.json")),
    out: Path = typer.Option(Path("report")),
) -> None:
    results = run_analysis(snapshot, out)
    for name in sorted(results):
        print(f"{name}: {hashlib.sha256(results[name]).hexdigest()}")


@app.command()
def verify(
    snapshot: Path = typer.Option(Path("snapshot/enriched_snapshot.json")),
    root: Path = typer.Option(Path(".")),
    out: Path = typer.Option(Path("report")),
) -> None:
    resolved_root = root.resolve()
    manifest_path = resolved_root / "snapshot" / "manifest.json"
    if not manifest_path.is_file():
        print("manifest missing")
        raise typer.Exit(code=1)
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(manifest_data, dict):
        files = manifest_data.get("files", {})
    else:
        files = manifest_data
    entries = _manifest_entries(files)
    mismatches: list[str] = []
    for relative_path, expected_digest in entries:
        try:
            actual_digest = collector_module.sha256_file(resolved_root / relative_path)
        except (OSError, TypeError, ValueError):
            actual_digest = ""
        if actual_digest != expected_digest:
            mismatches.append(relative_path)
    print(f"manifest files checked: {len(entries)}")
    if mismatches:
        for relative_path in mismatches:
            print(f"MISMATCH {relative_path}")
        raise typer.Exit(code=1)
    snapshot_path = _resolve_under_root(resolved_root, snapshot)
    out_path = _resolve_under_root(resolved_root, out)
    with tempfile.TemporaryDirectory() as temporary_directory:
        temporary_path = Path(temporary_directory)
        first_results = run_analysis(snapshot_path, temporary_path / "first")
        second_results = run_analysis(snapshot_path, temporary_path / "second")
        for name in sorted(first_results):
            digest = hashlib.sha256(first_results[name]).hexdigest()
            print(f"{name}: {digest}")
        replay_names = sorted(set(first_results) | set(second_results))
        replay_mismatches = [
            name for name in replay_names if first_results.get(name) != second_results.get(name)
        ]
        if replay_mismatches:
            for name in replay_mismatches:
                print(f"REPLAY MISMATCH {name}")
            raise typer.Exit(code=1)
        report_mismatches: list[str] = []
        for name in ("coverage.csv", "risk_summary.csv", "traced_path.md"):
            committed_path = out_path / name
            if committed_path.is_file() and committed_path.read_bytes() != first_results.get(name):
                report_mismatches.append(name)
        if report_mismatches:
            for name in report_mismatches:
                print(f"REPORT MISMATCH {name}")
            raise typer.Exit(code=1)
    print("replay: deterministic")
