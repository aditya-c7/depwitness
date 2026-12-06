import json
import os
import shutil
import subprocess
from pathlib import Path


def find_syft(repo_root: Path) -> Path:
    env_value = os.environ.get("DEPWITNESS_SYFT")
    if env_value:
        return Path(env_value)
    which_value = shutil.which("syft")
    if which_value:
        return Path(which_value)
    for candidate_name in ("syft.exe", "syft"):
        candidate = repo_root / ".tools" / candidate_name
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "syft executable not found; set DEPWITNESS_SYFT or install syft in .tools"
    )


def syft_version(syft_path: Path) -> str:
    result = subprocess.run(
        [str(syft_path), "version"],
        capture_output=True,
        text=True,
        check=True,
    )
    stripped = result.stdout.strip()
    return "; ".join(stripped.splitlines())


def ensure_scan_input(target_dir: Path, name: str, version: str) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    package_path = target_dir / "package.json"
    package_data = {
        "name": "depwitness-target",
        "private": True,
        "version": "0.0.0",
        "dependencies": {name: version},
    }
    content = json.dumps(package_data, indent=2) + "\n"
    if not package_path.is_file() or package_path.read_text(encoding="utf-8") != content:
        package_path.write_text(content, encoding="utf-8", newline="\n")
    npm_exe = shutil.which("npm") or shutil.which("npm.cmd") or "npm"
    if os.name == "nt":
        npm_command = [
            "cmd",
            "/c",
            npm_exe,
            "install",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
        ]
    else:
        npm_command = [npm_exe, "install", "--ignore-scripts", "--no-audit", "--no-fund"]
    subprocess.run(
        npm_command,
        cwd=target_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    return target_dir / "package-lock.json"


def generate_cyclonedx(syft_path: Path, target_dir: Path, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            str(syft_path),
            "scan",
            f"dir:{target_dir.resolve()}",
            "-o",
            f"cyclonedx-json={out_path.resolve()}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return out_path


def parse_cyclonedx_purls(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return set()
    components = data.get("components")
    if not isinstance(components, list):
        return set()
    purls: set[str] = set()
    for component in components:
        if not isinstance(component, dict):
            continue
        purl = component.get("purl")
        if isinstance(purl, str) and purl:
            purls.add(purl)
    return purls


def component_keys(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return set()
    components = data.get("components")
    if not isinstance(components, list):
        return set()
    keys: set[str] = set()
    for component in components:
        if not isinstance(component, dict):
            continue
        name = component.get("name")
        version = component.get("version")
        if isinstance(name, str) and name and version and name != "depwitness-target":
            keys.add(f"{name.lower()}@{version}")
    return keys
