"""The Patch Now! critical list: which CVEs it lists, and what each row carries."""

import json
import re
from datetime import date, datetime
from pathlib import Path
from urllib.parse import urlsplit

import requests

from data import osv
from data.blog_posts import BLOG_POSTS
from data.calendar_analysis import CalendarAnalyzer, normalize_vendor, package_fix, window_start, write_month_files
from data.vendor_aliases import VENDOR_ALIASES


YEAR = datetime.now().year
DAY = f"{YEAR}-03-04"


def nvd_entry(cve_id: str, score: float, **extra) -> dict:
    version = "cvssMetricV31"
    vector = f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:{'H' if score >= 9 else 'N'}"
    return {
        "cve": {
            "id": cve_id,
            "published": f"{DAY}T10:00:00.000",
            "vulnStatus": "Analyzed",
            "sourceIdentifier": "security@example.org",
            "descriptions": [{"lang": "en", "value": f"Bug in {cve_id}"}],
            "metrics": {version: [{"cvssData": {"version": "3.1", "vectorString": vector, "baseScore": score}}]},
            **extra,
        }
    }


def test_lists_kev_at_any_score_and_others_only_from_cvss_9(tmp_path: Path) -> None:
    cache, out = tmp_path / "cache", tmp_path / "out"
    cache.mkdir()
    out.mkdir()
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X"
    records = [
        nvd_entry("CVE-0000-0001", 7.5),  # on KEV, below 9: listed
        nvd_entry("CVE-0000-0002", 7.5),  # neither: left out
        nvd_entry(
            "CVE-0000-0003",
            9.0,
            metrics={"cvssMetricV40": [{"cvssData": {"version": "4.0", "vectorString": v4, "baseScore": 9.0}}]},
            weaknesses=[{"description": [{"value": "CWE-89"}]}],
            references=[
                {"url": "https://example.com/advisory", "tags": ["Vendor Advisory"]},
                {"url": "https://example.com/patch", "tags": ["Patch"]},
            ],
            configurations=[
                {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:web_portal:*"}]}]}
            ],
            affected=[
                {
                    "affectedData": [
                        {
                            "collectionURL": "https://www.npmjs.com/package/@acme/portal",
                            "versions": [
                                {"version": "10.0.0", "lessThan": "10.0.2", "status": "affected"},
                                {"version": "9.0.0", "lessThan": "9.4.1", "status": "affected"},
                            ],
                        }
                    ]
                }
            ],
        ),
    ]
    (cache / "nvd.json").write_text(json.dumps(records))
    (cache / "known_exploited_vulnerabilities.json").write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-0000-0001",
                        "dateAdded": f"{YEAR}-03-10",
                        "dueDate": f"{YEAR}-03-31",
                        "knownRansomwareCampaignUse": "Known",
                        "notes": "https://vendor.example/fix-0001 ; BOD 26-04: https://www.cisa.gov/bod ; https://nvd.nist.gov/vuln/detail/CVE-0000-0001",
                    },
                ]
            }
        )
    )
    (cache / "epss_scores-current.json").write_text(
        json.dumps(
            {
                "CVE-0000-0003": {"epss_score": 0.25, "epss_percentile": 0.97},
            }
        )
    )

    CalendarAnalyzer(tmp_path, cache, out, quiet=True).generate_calendar_analysis()

    index = json.loads((out / "critical_cves_current_year.json").read_text())
    assert index["days"] == {DAY: 2}
    assert index["kev_as_of"] == f"{YEAR}-03-10"

    rows = {r["id"]: r for r in json.loads((out / "critical" / f"{DAY}.json").read_text())}
    assert set(rows) == {"CVE-0000-0001", "CVE-0000-0003"}

    kev = rows["CVE-0000-0001"]
    assert (kev["kev_added"], kev["kev_due"], kev["ransomware"]) == (f"{YEAR}-03-10", f"{YEAR}-03-31", True)
    assert kev["vendor"] == "Example" and kev["vendor_is_cna"] is True
    # CISA's own link and NVD's are skipped; the vendor's fix is the link.
    assert (kev["fix_url"], kev["fix_kind"]) == ("https://vendor.example/fix-0001", "advisory")

    crit = rows["CVE-0000-0003"]
    assert (crit["vendor"], crit["product"]) == ("acme", "web portal")
    assert (crit["cwe"], crit["cwe_name"]) == ("CWE-89", "SQL Injection")
    assert crit["cvss_version"] == "4.0"
    assert crit["vector"] == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert (crit["epss"], crit["epss_pct"]) == (0.25, 0.97)
    assert (crit["fix_url"], crit["fix_kind"]) == ("https://example.com/patch", "patch")
    # The name comes from the registry URL when packageName is missing; versions sort numerically.
    assert crit["pkg"] == {"eco": "npm", "name": "@acme/portal", "fixed": ["9.4.1", "10.0.2"]}
    assert "pkg" not in kev

    # The opening table lists only rows with a fix, each tagged with its day.
    fixable = json.loads((out / "critical" / "fixable.json").read_text())
    assert fixable == [{"date": DAY, **kev}, {"date": DAY, **crit}]
    # The ID index also lists rows the opening table hides, so a search can find them.
    ids = json.loads((out / "critical" / "ids.json").read_text())
    assert ids == {"CVE-0000-0001": DAY, "CVE-0000-0003": DAY}


def test_window_is_the_last_12_calendar_months() -> None:
    assert window_start(date(2026, 12, 19)) == "2026-01-01"
    assert window_start(date(2027, 1, 1)) == "2026-02-01"
    assert window_start(date(2027, 11, 30)) == "2026-12-01"


def test_lists_the_window_and_cves_added_to_kev_in_it_however_old(tmp_path: Path) -> None:
    cache, out = tmp_path / "cache", tmp_path / "out"
    cache.mkdir()
    out.mkdir()
    records = [
        nvd_entry("CVE-2025-0001", 9.8, published="2025-12-31T23:00:00.000"),  # before the window: left out
        nvd_entry("CVE-2026-0002", 9.8, published="2026-01-01T00:30:00.000"),  # first day of the window
        nvd_entry("CVE-2024-0003", 7.5, published="2024-05-06T10:00:00.000"),  # added to KEV in the window
        nvd_entry("CVE-2024-0004", 9.8, published="2024-05-06T10:00:00.000"),  # added to KEV before it
    ]
    (cache / "nvd.json").write_text(json.dumps(records))
    kev = [("CVE-2024-0003", "2026-03-10"), ("CVE-2024-0004", "2025-12-31")]
    (cache / "known_exploited_vulnerabilities.json").write_text(
        json.dumps({"vulnerabilities": [{"cveID": c, "dateAdded": d, "dueDate": d} for c, d in kev]})
    )

    analyzer = CalendarAnalyzer(tmp_path, cache, out, quiet=True)
    analyzer.since = window_start(date(2026, 12, 19))
    analyzer.generate_calendar_analysis()

    index = json.loads((out / "critical_cves_current_year.json").read_text())
    assert index["since"] == "2026-01-01"
    assert index["days"] == {"2026-01-01": 1, "2024-05-06": 1}
    old = json.loads((out / "critical" / "2024-05-06.json").read_text())
    assert [(r["id"], r["kev_added"]) for r in old] == [("CVE-2024-0003", "2026-03-10")]
    # Month views find older KEV additions in one file instead of every old day.
    old_kev = json.loads((out / "critical" / "old_kev.json").read_text())
    assert old_kev == [{"date": "2024-05-06", **old[0]}]


def test_vendor_names_merge_into_one_spelling(tmp_path: Path) -> None:
    cache, out = tmp_path / "cache", tmp_path / "out"
    cache.mkdir()
    out.mkdir()

    def cpe(criteria: str) -> dict:
        return {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": criteria}]}]}]}

    records = [
        # CPE escapes colons inside a name; they must not split the vendor field.
        nvd_entry("CVE-0000-0001", 9.8, **cpe("cpe:2.3:a:archive\\:\\:tar_project:archive\\:\\:tar:*:*")),
        # Aliases, matched in any case.
        nvd_entry("CVE-0000-0002", 9.8, **cpe("cpe:2.3:a:golang:go:*")),
        nvd_entry("CVE-0000-0003", 9.8, **affected({"vendor": "Go Standard Library", "product": "net/http"})),
        # Case-only duplicates take the capitalized spelling, even when it is the rarer one.
        nvd_entry("CVE-0000-0004", 9.8, **cpe("cpe:2.3:a:acme:portal:*")),
        nvd_entry("CVE-0000-0005", 9.8, **cpe("cpe:2.3:a:acme:portal:*")),
        nvd_entry("CVE-0000-0006", 9.8, **affected({"vendor": "Acme", "product": "portal"})),
        # NVD's lowercase CPE name takes the CNA's capitalization from the same record.
        nvd_entry(
            "CVE-0000-0007",
            9.8,
            **cpe("cpe:2.3:a:widgetco:gateway:*"),
            **affected({"vendor": "WidgetCo", "product": "Gateway"}),
        ),
        # Zero-width spaces some CNAs paste into names are dropped.
        nvd_entry("CVE-0000-0008", 9.8, **affected({"vendor": "Bolt \u200b\u200bLabs", "product": "panel"})),
        # On KEV, the CPE naming CISA's vendor or product wins over a product that bundles the bug.
        nvd_entry(
            "CVE-0000-0009",
            7.8,
            configurations=[
                {
                    "nodes": [
                        {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:juniper:junos:*"}]},
                        {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:isc:bind:*"}]},
                    ]
                }
            ],
        ),
    ]
    (cache / "nvd.json").write_text(json.dumps(records))
    kev = {"cveID": "CVE-0000-0009", "vendorProject": "ISC", "product": "BIND", "dateAdded": f"{YEAR}-03-10"}
    (cache / "known_exploited_vulnerabilities.json").write_text(json.dumps({"vulnerabilities": [kev]}))
    (cache / "epss_scores-current.json").write_text("{}")

    CalendarAnalyzer(tmp_path, cache, out, quiet=True).generate_calendar_analysis()

    rows = {r["id"]: r for r in json.loads((out / "critical" / f"{DAY}.json").read_text())}
    assert rows["CVE-0000-0009"]["product"] == "bind"
    assert (rows["CVE-0000-0001"]["vendor"], rows["CVE-0000-0001"]["product"]) == (
        "archive::tar project",
        "archive::tar",
    )
    assert rows["CVE-0000-0002"]["vendor"] == rows["CVE-0000-0003"]["vendor"] == "Go"
    assert {rows[f"CVE-0000-000{i}"]["vendor"] for i in (4, 5, 6)} == {"Acme"}
    assert (rows["CVE-0000-0007"]["vendor"], rows["CVE-0000-0007"]["product"]) == ("WidgetCo", "gateway")
    assert rows["CVE-0000-0008"]["vendor"] == "Bolt Labs"


def test_vendor_aliases_are_keyed_the_way_names_are_looked_up() -> None:
    # A key with capitals or doubled spaces never matches, and an alias whose name is
    # itself aliased gives one vendor two names, so either mistake fails silently.
    for key, name in VENDOR_ALIASES.items():
        assert key == " ".join(key.split()).lower(), key
        assert normalize_vendor(name) == name, (key, name)


def test_blog_posts_are_well_formed() -> None:
    # The table looks posts up by exact CVE ID, so a lowercase or mistyped ID never shows,
    # and the build adds UTM tags itself, so a pasted tracking link would get them twice.
    for cve, url in BLOG_POSTS.items():
        assert re.fullmatch(r"CVE-\d{4}-\d{4,}", cve), cve
        parts = urlsplit(url)
        assert parts.scheme == "https" and "." in parts.netloc, (cve, url)
        assert not any(c.isspace() for c in url) and "utm_" not in parts.query, (cve, url)


def affected(*entries: dict) -> dict:
    return {"affected": [{"affectedData": list(entries)}]}


def test_package_fix_needs_a_registry_package_with_a_fixed_version() -> None:
    maven = "https://repo.maven.apache.org/maven2"
    # A plugin directory is not a dependency registry, so the Maven entry after it wins.
    cve = affected(
        {
            "collectionURL": "https://wordpress.org/plugins",
            "packageName": "give",
            "versions": [{"version": "0", "lessThan": "4.1", "status": "affected"}],
        },
        {
            "collectionURL": maven,
            "packageName": "org.acme:core",
            "versions": [
                {
                    "version": "0",
                    "lessThanOrEqual": "2.2.5",
                    "status": "affected",
                    "changes": [{"at": "2.2.6", "status": "unaffected"}],
                },
                {"version": "3.0.0", "status": "unaffected"},
            ],
        },
    )
    assert package_fix(cve) == {"eco": "Maven", "name": "org.acme:core", "fixed": ["2.2.6", "3.0.0"]}

    # No fixed version: only an upper bound, a wildcard, a commit, or free text.
    for versions in (
        [{"version": "0", "lessThanOrEqual": "1.0.0", "status": "affected"}],
        [{"version": "0.1.0", "lessThan": "*", "status": "affected"}],
        [{"version": "0", "lessThan": "4c4642cfd274", "status": "affected", "versionType": "git"}],
        [{"version": "1.2.0", "lessThan": "patched v1.3.5", "status": "affected"}],
    ):
        assert (
            package_fix(affected({"collectionURL": maven, "packageName": "org.acme:core", "versions": versions}))
            is None
        )


def test_prompt_rows_keep_the_full_description_and_find_an_untagged_advisory(tmp_path: Path) -> None:
    cache, out = tmp_path / "cache", tmp_path / "out"
    cache.mkdir()
    out.mkdir()
    long = "A long description. " * 12
    npm = {
        "collectionURL": "https://www.npmjs.com/package/left-pad",
        "versions": [{"version": "1.0.0", "lessThan": "1.3.1", "status": "affected"}],
    }
    refs = [
        {"url": "https://github.com/acme/left-pad/commit/abc"},
        {"url": "https://github.com/acme/left-pad/security/advisories/GHSA-aaaa-bbbb-cccc"},
    ]
    records = [
        nvd_entry("CVE-0000-0001", 9.8, descriptions=[{"lang": "en", "value": long}], references=refs, **affected(npm)),
        # Without a package, the description is cut and untagged references don't count as a fix.
        nvd_entry("CVE-0000-0002", 9.8, descriptions=[{"lang": "en", "value": long}], references=refs),
    ]
    (cache / "nvd.json").write_text(json.dumps(records))
    (cache / "known_exploited_vulnerabilities.json").write_text(json.dumps({"vulnerabilities": []}))
    (cache / "epss_scores-current.json").write_text("{}")

    CalendarAnalyzer(tmp_path, cache, out, quiet=True).generate_calendar_analysis()

    rows = {r["id"]: r for r in json.loads((out / "critical" / f"{DAY}.json").read_text())}
    assert rows["CVE-0000-0001"]["description"] == long.strip()
    assert rows["CVE-0000-0001"]["fix_url"] == refs[1]["url"]
    assert len(rows["CVE-0000-0002"]["description"]) == 160
    assert "fix_url" not in rows["CVE-0000-0002"]


def test_month_files_list_old_kev_cves_in_the_month_cisa_added_them(tmp_path: Path) -> None:
    """The Markdown Worker reads one month file per page, so each must hold exactly that month's view."""
    (tmp_path / "months").mkdir()
    (tmp_path / "months" / "2025-12.json").write_text("[]")  # a month that has left the window
    fixable = [
        {"date": "2026-03-31", "id": "CVE-2026-3"},
        # Published in March, added to KEV in April: still a March CVE, like the homepage shows it.
        {"date": "2026-03-02", "id": "CVE-2026-2", "kev_added": "2026-04-01"},
        # Published before the window, so it belongs to the month CISA added it.
        {"date": "2016-04-26", "id": "CVE-2016-3081", "kev_added": "2026-04-15"},
    ]
    write_month_files(tmp_path, fixable, "2026-01-01")

    months = {p.stem: [r["id"] for r in json.loads(p.read_text())] for p in (tmp_path / "months").glob("*.json")}
    assert months == {"2026-03": ["CVE-2026-3", "CVE-2026-2"], "2026-04": ["CVE-2016-3081"]}


def test_osv_package_merges_version_lines_and_skips_what_a_manifest_cannot_require() -> None:
    def entry(eco: str, name: str, *fixed: str, kind: str = "SEMVER") -> dict:
        events = [{"introduced": "0"}, *({"fixed": f} for f in fixed)]
        return {"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": kind, "events": events}]}

    # GitHub lists Next.js once per version line; a Git commit and a second package don't count.
    ghsa = {
        "affected": [
            entry("Bitnami", "next", "1.0.0"),
            entry("npm", "next", "15.2.3"),
            entry("npm", "@next/env", "9.9.9"),
            entry("npm", "next", "12.3.5"),
            entry("npm", "next", "6687ab55a362", kind="GIT"),
        ]
    }
    assert osv.package(ghsa) == {"eco": "npm", "name": "next", "fixed": ["12.3.5", "15.2.3"]}
    # A Go pseudo-version names a commit, so Grafana's entry has no fix and Drupal's wins, as Composer.
    mixed = {
        "affected": [
            entry("Go", "github.com/grafana/grafana", "0.0.0-20250521183405-c7a690348df7"),
            entry("Packagist", "drupal/core", "11.4.15", "10.6.24"),
        ]
    }
    assert osv.package(mixed) == {"eco": "Composer", "name": "drupal/core", "fixed": ["10.6.24", "11.4.15"]}


def test_osv_fills_the_package_when_nvd_names_none(tmp_path: Path, monkeypatch) -> None:
    cache, out = tmp_path / "cache", tmp_path / "out"
    cache.mkdir()
    out.mkdir()
    long = "A long description. " * 12
    nvd = [nvd_entry("CVE-0000-0003", 9.8, descriptions=[{"lang": "en", "value": long}])]
    (cache / "nvd.json").write_text(json.dumps(nvd))
    (cache / "known_exploited_vulnerabilities.json").write_text(json.dumps({"vulnerabilities": []}))
    (cache / "epss_scores-current.json").write_text("{}")
    advisory = "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
    records = {
        # OSV's CVE record has only commits; its GitHub alias names the package. Distro aliases are skipped.
        "CVE-0000-0003": {
            "id": "CVE-0000-0003",
            "aliases": ["SUSE-SU-2026:1", "GHSA-aaaa-bbbb-cccc"],
            "affected": [{"ranges": [{"type": "GIT", "events": [{"fixed": "abc123"}]}]}],
        },
        "GHSA-aaaa-bbbb-cccc": {
            "id": "GHSA-aaaa-bbbb-cccc",
            "references": [{"type": "WEB", "url": "https://example.org"}, {"type": "ADVISORY", "url": advisory}],
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "left-pad"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.1"}]}],
                }
            ],
        },
    }

    def build() -> dict:
        CalendarAnalyzer(tmp_path, cache, out, quiet=True).generate_calendar_analysis()
        return json.loads((out / "critical" / f"{DAY}.json").read_text())[0]

    def unreachable(vuln_id: str) -> None:
        raise requests.ConnectionError

    # OSV down and nothing cached: the build still runs, and the next build asks again.
    monkeypatch.setattr(osv, "_get", unreachable)
    assert "pkg" not in build()
    assert json.loads((cache / "osv.json").read_text()) == {}

    calls: list[str] = []
    monkeypatch.setattr(osv, "_get", lambda vuln_id: calls.append(vuln_id) or records.get(vuln_id))
    row = build()
    assert calls == ["CVE-0000-0003", "GHSA-aaaa-bbbb-cccc"]
    assert row["pkg"] == {"eco": "npm", "name": "left-pad", "fixed": ["1.3.1"]}
    assert row["fix_url"] == advisory
    assert row["description"] == long.strip()

    # The next build reads the cache instead of asking OSV.
    monkeypatch.setattr(osv, "_get", unreachable)
    assert build()["pkg"]["name"] == "left-pad"
