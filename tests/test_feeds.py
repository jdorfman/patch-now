"""The Atom feeds and kev.json: which rows they carry, and that rebuilds don't repeat entries."""

import json
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

from data.feeds import write_feeds


ATOM = {"a": "http://www.w3.org/2005/Atom"}


def write_day(critical: Path, day: str, rows: list[dict]) -> None:
    (critical / f"{day}.json").write_text(json.dumps(rows))


def test_feeds_list_window_kev_additions_and_finished_days(tmp_path: Path) -> None:
    critical = tmp_path / "data" / "critical"
    critical.mkdir(parents=True)
    (tmp_path / "data" / "critical_cves_current_year.json").write_text(json.dumps({"since": "2026-01-01"}))
    kev = {"kev_due": "2026-12-19", "fix_url": "https://example.com/fix?a=1&b=2", "fix_kind": "advisory"}
    # Published long ago, added to KEV in the window: in the KEV feed, not in any digest.
    write_day(
        critical,
        "2016-04-26",
        [{"id": "CVE-2016-0001", "cvss": 8.1, "vendor": "Acme", "kev_added": "2026-12-16", **kev}],
    )
    # Added to KEV before the window: in neither.
    write_day(
        critical,
        "2025-11-03",
        [{"id": "CVE-2025-0001", "cvss": 9.8, "vendor": "Acme", "kev_added": "2025-11-03", **kev}],
    )
    write_day(
        critical,
        "2026-12-16",
        [
            {
                "id": "CVE-2026-0003",
                "cvss": 9.8,
                "vendor": "Acme",
                "epss": 0.5,
                "epss_pct": 0.99,
                "fix_url": "https://example.com/p",
                "fix_kind": "patch",
            },
            {
                "id": "CVE-2026-0002",
                "cvss": 9.1,
                "vendor": "Acme & Sons",
                "description": "<script> & co",
                "kev_added": "2026-12-17",
                **kev,
            },
            {"id": "CVE-2026-0004", "cvss": 9.9, "vendor": "Acme"},
        ],
    )
    # Today's list is still growing, so it waits for tomorrow's build.
    write_day(
        critical,
        "2026-12-23",
        [{"id": "CVE-2026-0005", "cvss": 9.5, "vendor": "Acme", "fix_url": "https://example.com/x"}],
    )

    write_feeds(tmp_path, today=date(2026, 12, 23))
    first = {p: (tmp_path / "feeds" / p).read_text() for p in ("kev.xml", "cves.xml")}

    kev_ids = [r["id"] for r in json.loads((critical / "kev.json").read_text())]
    assert kev_ids == ["CVE-2026-0002", "CVE-2016-0001"]

    kev_feed = ET.fromstring(first["kev.xml"])
    entries = kev_feed.findall("a:entry", ATOM)
    assert [e.findtext("a:id", namespaces=ATOM) for e in entries] == [
        "tag:patch-now.justindorfman.com,2026-12-17:kev/CVE-2026-0002",
        "tag:patch-now.justindorfman.com,2026-12-16:kev/CVE-2016-0001",
    ]
    assert kev_feed.findtext("a:updated", namespaces=ATOM) == "2026-12-17T00:00:00Z"
    assert "&lt;script&gt; &amp; co" in entries[0].findtext("a:content", namespaces=ATOM)

    digests = ET.fromstring(first["cves.xml"]).findall("a:entry", ATOM)
    assert [d.findtext("a:title", namespaces=ATOM) for d in digests] == ["Dec 16: 3 new critical CVEs, 2 with a fix"]
    content = digests[0].findtext("a:content", namespaces=ATOM)
    # KEV first, then by EPSS; the row without a fix is only counted.
    assert content.index("CVE-2026-0002") < content.index("CVE-2026-0003")
    assert "CVE-2026-0004" not in content and "1 without a fix yet" in content

    # An hourly rebuild later the same day changes nothing a reader sees.
    write_feeds(tmp_path, today=date(2026, 12, 23))
    assert first == {p: (tmp_path / "feeds" / p).read_text() for p in ("kev.xml", "cves.xml")}
