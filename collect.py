#!/usr/bin/env python3
"""Inventory three pinned runtime installs, then query public Scorecard and OSV APIs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import quote
from urllib.request import Request, urlopen

TARGETS = (
    ('Flask', 'pypi', 'flask', '3.1.2', 'pallets/flask'),
    ('Requests', 'pypi', 'requests', '2.32.5', 'psf/requests'),
    ('Express', 'npm', 'express', '5.1.0', 'expressjs/express'),
)

def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')

def check_api(url, path, payload=None):
    headers = {'User-Agent': 'DepWitness-BEAR-pilot/1', 'Accept': 'application/json'}
    body = None
    if payload is not None:
        headers['Content-Type'] = 'application/json'
        body = json.dumps(payload).encode()
    with urlopen(Request(url, data=body, headers=headers), timeout=35) as response:
        raw = response.read()
    value = json.loads(raw)
    path.write_bytes(raw)
    return value

def scan(root, syft, out):
    label, kind, name, version, repository = root
    target = out / name
    target.mkdir()
    with tempfile.TemporaryDirectory(prefix=f'depwitness-{name}-') as tmp:
        folder = Path(tmp)
        if kind == 'npm':
            write_json(folder / 'package.json', {'name': 'depwitness-root', 'version': '0.0.0', 'private': True, 'dependencies': {name: version}})
            subprocess.run(['npm', 'install', '--ignore-scripts', '--omit=dev', '--no-audit', '--no-fund', '--registry=https://registry.npmjs.org'], cwd=folder, check=True, stdout=subprocess.DEVNULL)
            (target / 'package-lock.json').write_bytes((folder / 'package-lock.json').read_bytes())
            # Give Syft the resolved runtime lockfile, isolated from the synthetic project.
            inventory = folder / 'lock'
            inventory.mkdir()
            (inventory / 'package-lock.json').write_bytes((target / 'package-lock.json').read_bytes())
        else:
            inventory = folder / 'packages'
            subprocess.run([sys.executable, '-m', 'pip', '--isolated', 'install', '--index-url=https://pypi.org/simple', '--only-binary=:all:', '--no-compile', '--ignore-installed', '--disable-pip-version-check', '--quiet', '--target', str(inventory), f'{name}=={version}'], check=True)
        sbom = target / 'syft.cdx.json'
        # Use a stable source name in the SBOM. No local absolute path in source metadata.
        cmd = [syft, f'dir:{inventory.name}', '--source-name', f'{name}-runtime', '-o', 'cyclonedx-json']
        if kind == 'npm':
            cmd += ['--select-catalogers=+javascript-lock-cataloger']
        with sbom.open('wb') as stream:
            subprocess.run(cmd, cwd=inventory.parent, stdout=stream, check=True)
    components = json.loads(sbom.read_bytes())['components']
    prefix = f'pkg:{kind}/'
    purls = sorted({c['purl'].split('?', 1)[0].split('#', 1)[0] for c in components
                    if c.get('purl', '').startswith(prefix) and '@' in c['purl']})
    expect = f'{prefix}{quote(name)}@{version}'
    assert expect in purls, f'{expect} absent from Syft inventory'
    versions = [p for p in purls if p != expect]
    write_json(target / 'osv-request.json', {'queries': [{'package': {'purl': p}} for p in versions]})
    deps = check_api('https://api.osv.dev/v1/querybatch', target / 'osv-response.json',
                     {'queries': [{'package': {'purl': p}} for p in versions]})
    rows = deps['results']
    assert len(rows) == len(versions) and not any('next_page_token' in r for r in rows)
    scorecard = check_api(f'https://api.scorecard.dev/projects/github.com/{repository}', target / 'scorecard.json')
    score = scorecard['score']
    assert isinstance(score, (float, int)) and 0 <= score <= 10
    ret = {'project': label, 'version': version, 'ecosystem': kind, 'root_repository': repository,
           'dependency_versions': len(versions), 'versions_with_public_osv_matches': sum(bool(row.get('vulns')) for row in rows),
           'root_scorecard': score, 'root_scorecard_date': scorecard['date'],
           'root_scorecard_commit': scorecard['repo']['commit'], 'collected_at_utc': stamp()}
    print(json.dumps(ret), flush=True)
    return ret

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--syft', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    syft = str(args.syft.resolve(strict=True))
    out = args.output.resolve()
    out.mkdir(parents=True)
    started = stamp()
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = list(pool.map(lambda root: scan(root, syft, out), TARGETS))
    files = {str(f.relative_to(out)): sha256(f.read_bytes()).hexdigest()
             for f in sorted(out.rglob('*')) if f.is_file()}
    write_json(out / 'summary.json', {'started_at_utc': started, 'finished_at_utc': stamp(),
               'syft': subprocess.check_output([syft, 'version'], text=True).strip(),
               'python': sys.version, 'npm': subprocess.check_output(['npm', '--version'], text=True).strip(),
               'files_sha256': files, 'results': rows})

if __name__ == '__main__':
    main()
