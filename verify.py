"""Verify saved evidence and reproduce the three rows without network access."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

def read(path):
    return json.loads(path.read_bytes())

def verify(out):
    summary = read(out / 'summary.json')
    for filename, digest in summary['files_sha256'].items():
        if sha256((out / filename).read_bytes()).hexdigest() != digest:
            raise ValueError(f'Hash mismatch: {filename}')
    for item in summary['results']:
        name, kind = item['project'].lower(), item['ecosystem']
        folder = out / name
        root = f"pkg:{kind}/{name}@{item['version']}"
        purls = {
            part['purl'].split('?', 1)[0].split('#', 1)[0]
            for part in read(folder / 'syft.cdx.json')['components']
            if part.get('purl', '').startswith(f'pkg:{kind}/') and '@' in part['purl']
        }
        purls.remove(root)
        req = [q['package']['purl'] for q in read(folder / 'osv-request.json')['queries']]
        hits = read(folder / 'osv-response.json')['results']
        scorecard = read(folder / 'scorecard.json')
        assert sorted(purls) == req
        assert len(hits) == len(req) == item['dependency_versions']
        assert not any('next_page_token' in row for row in hits)
        assert sum(bool(row.get('vulns')) for row in hits) == item['versions_with_public_osv_matches']
        assert scorecard['score'] == item['root_scorecard']
        assert scorecard['date'] == item['root_scorecard_date']
        assert scorecard['repo']['commit'] == item['root_scorecard_commit']
        print(f"{item['project']} {item['version']}: {len(purls)} dependencies; "
              f"{item['versions_with_public_osv_matches']} with OSV matches; "
              f"root repository Scorecard {scorecard['score']:.1f}/10")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path, nargs='?', default=Path('snapshot'))
    verify(parser.parse_args().snapshot)
