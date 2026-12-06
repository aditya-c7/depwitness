from depwitness.collector import canonical_osv_id, dedupe_osv_records


def test_canonical_osv_id_uses_cve_alias():
    record = {"id": "GHSA-aaaa", "aliases": ["CVE-2026-0001", "GHSA-aaaa"]}
    assert canonical_osv_id(record) == "CVE-2026-0001"


def test_canonical_osv_id_sorts_cve_aliases():
    record = {
        "id": "GHSA-aaaa",
        "aliases": ["CVE-2026-0002", "CVE-2026-0001", "GHSA-aaaa"],
    }
    assert canonical_osv_id(record) == "CVE-2026-0001"


def test_canonical_osv_id_falls_back_to_id():
    record = {"id": "GHSA-bbbb", "aliases": ["GHSA-bbbb"]}
    assert canonical_osv_id(record) == "GHSA-bbbb"
    empty = {"id": "GHSA-cccc", "aliases": []}
    assert canonical_osv_id(empty) == "GHSA-cccc"


def test_dedupe_osv_records_collapses_shared_cve():
    records = [
        {"id": "GHSA-aaaa", "aliases": ["CVE-2026-0001", "GHSA-aaaa"]},
        {"id": "GHSA-bbbb", "aliases": ["CVE-2026-0001", "GHSA-bbbb"]},
    ]
    assert dedupe_osv_records(records) == ["CVE-2026-0001"]


def test_dedupe_osv_records_empty():
    assert dedupe_osv_records([]) == []
