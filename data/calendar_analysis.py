#!/usr/bin/env python3
"""
Calendar Analysis Module for CVE.ICU
Generates daily CVE publication data for calendar heatmap visualization
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import numpy as np


try:
    from data import osv
    from data.cna_analysis import CNAAnalyzer
    from data.cwe_analysis import CWE_NAMES
    from data.logging_config import get_logger
    from data.vendor_aliases import VENDOR_ALIASES
except ImportError:  # pragma: no cover - depends on how the module is imported
    import osv  # type: ignore[no-redef]
    from cna_analysis import CNAAnalyzer  # type: ignore[no-redef]
    from cwe_analysis import CWE_NAMES  # type: ignore[no-redef]
    from logging_config import get_logger  # type: ignore[no-redef]
    from vendor_aliases import VENDOR_ALIASES  # type: ignore[no-redef]

logger = get_logger(__name__)

# Package registries a CNA's collectionURL can name, by host. A CVE in one of these
# is fixed by upgrading a dependency, which an Agentic Batch Changes prompt can do.
REGISTRIES = {
    "npmjs.com": "npm",
    "npmjs.org": "npm",
    "pypi.org": "PyPI",
    "pypi.python.org": "PyPI",
    "repo.maven.apache.org": "Maven",
    "repo1.maven.org": "Maven",
    "pkg.go.dev": "Go",
    "golang.org": "Go",
    "crates.io": "Cargo",
    "rubygems.org": "RubyGems",
    "packagist.org": "Composer",
    "nuget.org": "NuGet",
    "hex.pm": "Hex",
}
VERSION = re.compile(r"v?\d+(\.\d+)*([-+.][0-9A-Za-z.-]+)?")


def normalize_vendor(name: str) -> str:
    """One spelling per vendor: collapse spaces, drop stray backslashes and zero-width spaces, apply aliases."""
    name = " ".join(name.replace("\\", " ").replace("\u200b", "").split())
    return VENDOR_ALIASES.get(name.lower(), name)


def _letters(s: str) -> str:
    """Lowercase letters and digits only, to match names spelled differently ("Linux Kernel", "linux_kernel")."""
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _kev_fix_url(notes: str) -> str | None:
    """The first link in a KEV entry's notes that isn't CISA's own or NVD's: the vendor's fix."""
    for url in re.findall(r"https?://[^\s;]+", notes):
        host = urlparse(url).netloc.lower()
        if not host.endswith(("cisa.gov", "nvd.nist.gov")):
            return str(url).rstrip(".,)")
    return None


def _cpe_fields(criteria: str) -> list[str]:
    """Split a CPE 2.3 name on its colons, keeping escaped ones such as archive\\:\\:tar."""
    return [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", criteria)]


def _version_key(v: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", v)]


def package_fix(cve: dict[str, Any]) -> dict[str, Any] | None:
    """The first affected package in a known registry with a fixed version, if any.

    Fixed versions come from an affected range's lessThan or its unaffected change
    point, or from an unaffected version entry. Git commits, dates, RPM builds and
    free text are not versions a manifest can require, so they are ignored.
    """
    for src in cve.get("affected", []):
        for a in src.get("affectedData", []):
            url = urlparse(a.get("collectionURL") or "")
            host = (url.hostname or "").removeprefix("www.")
            eco = next((e for h, e in REGISTRIES.items() if host == h or host.endswith("." + h)), None)
            path = re.search(r"/(?:package|project|gems|packages|crates)/(.+?)/?$", url.path)
            name = a.get("packageName") or (path and path.group(1))
            if not eco or not name:
                continue
            fixed: list[str] = []
            for v in a.get("versions", []):
                if v.get("versionType") in ("git", "date", "rpm"):
                    continue
                if v.get("status") == "affected":
                    found = [c.get("at") for c in v.get("changes", []) if c.get("status") == "unaffected"]
                    found.append(v.get("lessThan"))
                elif v.get("status") == "unaffected" and not v.get("lessThan"):
                    found = [v.get("version")]
                else:
                    continue
                fixed += [f for f in found if f and VERSION.fullmatch(f) and f.strip("v0.") and f not in fixed]
            if fixed:
                return {"eco": eco, "name": name, "fixed": sorted(fixed, key=_version_key)}
    return None


def window_start(today: date | None = None) -> str:
    """First day of the 12 calendar months the Patch Now! table covers, the current UTC month included."""
    today = today or datetime.now(UTC).date()
    months = today.year * 12 + today.month - 1 - 11
    return f"{months // 12:04d}-{months % 12 + 1:02d}-01"


def write_month_files(day_dir: Path, fixable: list[dict[str, Any]], since: str) -> None:
    """Write the rows each month view shows with "Has a fix" on to critical/months/YYYY-MM.json.

    The Markdown Worker reads one month at a time, because parsing the whole of
    fixable.json can take more CPU than a free-plan Worker gets per request.
    CVEs published before the window are listed in the month CISA added them to KEV.
    """
    months: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in fixable:
        old = row["date"] < since and row.get("kev_added")
        months[row["kev_added"][:7] if old else row["date"][:7]].append(row)
    month_dir = day_dir / "months"
    month_dir.mkdir(exist_ok=True)
    for stale in month_dir.glob("*.json"):
        if stale.stem not in months:
            stale.unlink()
    for month, rows in months.items():
        with open(month_dir / f"{month}.json", "w", encoding="utf-8") as f:
            json.dump(rows, f, separators=(",", ":"), ensure_ascii=False)


@dataclass
class CalendarAnalyzer:
    """Analyzer for generating calendar-based CVE publication data"""

    base_dir: Path
    cache_dir: Path
    data_dir: Path
    quiet: bool = False

    def __post_init__(self) -> None:
        """Convert path arguments to Path objects and set up derived attributes."""
        self.base_dir = Path(self.base_dir)
        self.cache_dir = Path(self.cache_dir)
        self.data_dir = Path(self.data_dir)
        self.nvd_file: Path = self.cache_dir / "nvd.json"
        self.since: str = window_start()

    def load_nvd_data(self) -> list[dict[str, Any]]:
        """Load and parse NVD data from JSONL file"""
        if not self.quiet:
            logger.info("    📂 Loading NVD data for calendar analysis...")

        if not self.nvd_file.exists():
            logger.error(f"    ❌ NVD file not found: {self.nvd_file}")
            return []

        cve_records = []
        # CVEs CISA added to KEV in the window are listed whenever they were published.
        kev_ids = {
            v["cveID"]
            for v in self._read_cache_json("known_exploited_vulnerabilities.json").get("vulnerabilities", [])
            if v.get("dateAdded", "") >= self.since
        }
        try:
            with open(self.nvd_file, encoding="utf-8") as f:
                data = json.load(f)

            if not self.quiet:
                logger.info(f"    📊 Processing {len(data):,} CVE records for calendar analysis...")

            for entry in data:
                try:
                    cve_id = entry.get("cve", {}).get("id", "")
                    published = entry.get("cve", {}).get("published", "")

                    # Extract CVSS score (try v3.1 first, then v3.0, then v2.0)
                    cvss_score = None
                    metrics = entry.get("cve", {}).get("metrics", {})

                    if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                        cvss_score = metrics["cvssMetricV31"][0].get("cvssData", {}).get("baseScore")
                    elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
                        cvss_score = metrics["cvssMetricV30"][0].get("cvssData", {}).get("baseScore")
                    elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
                        cvss_score = metrics["cvssMetricV2"][0].get("cvssData", {}).get("baseScore")

                    # The per-CVE list shows the newest version, like the rest of the site.
                    # Many new CVEs carry only v4.0, which cvss_score above ignores.
                    display_score = next(
                        (
                            metrics[k][0].get("cvssData", {}).get("baseScore")
                            for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
                            if metrics.get(k)
                        ),
                        None,
                    )

                    # Skip rejected CVEs
                    status = entry.get("cve", {}).get("vulnStatus", "")
                    if "Rejected" in status:
                        continue

                    if cve_id and published:
                        cve_records.append(
                            {
                                "cve_id": cve_id,
                                "published": published,
                                "cvss_score": cvss_score,
                                "display_score": display_score,
                                # The full record, kept only for the window's CVEs, feeds the critical list.
                                "cve": entry["cve"] if published >= self.since or cve_id in kev_ids else None,
                            }
                        )

                except (KeyError, TypeError, ValueError):
                    continue  # Skip malformed entries

            if not self.quiet:
                logger.info(f"    ✅ Loaded {len(cve_records):,} valid CVE records")
            return cve_records

        except (FileNotFoundError, json.JSONDecodeError, OSError) as e:
            logger.error(f"    ❌ Error loading NVD data: {e}")
            return []

    def process_daily_data(self, cve_records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Process CVE records into daily publication counts"""
        if not self.quiet:
            logger.info("    📅 Processing daily CVE publication data...")

        daily_counts: dict[str, int] = defaultdict(int)
        daily_scores: dict[str, list[float]] = defaultdict(list)

        for record in cve_records:
            try:
                # Parse publication date
                pub_date = datetime.fromisoformat(record["published"].replace("Z", "+00:00"))
                date_key = pub_date.strftime("%Y-%m-%d")

                daily_counts[date_key] += 1

                if record["cvss_score"] is not None:
                    daily_scores[date_key].append(record["cvss_score"])

            except (ValueError, KeyError, TypeError):
                continue  # Skip invalid dates

        # Calculate daily averages
        daily_data = {}
        for date_key, count in daily_counts.items():
            scores = daily_scores.get(date_key, [])

            entry: dict[str, Any] = {
                "date": date_key,
                "count": count,
            }
            # Only include CVSS fields when there is actual score data
            if scores:
                entry["avg_cvss_score"] = round(float(np.mean(scores)), 1)
                entry["cvss_count"] = len(scores)

            daily_data[date_key] = entry

        if not self.quiet:
            logger.info(f"    ✅ Processed {len(daily_data):,} days of CVE data")
        return daily_data

    def calculate_statistics(
        self, daily_data: dict[str, dict[str, Any]], cve_records: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Calculate overall statistics for the calendar analysis"""
        if not self.quiet:
            logger.info("    📊 Calculating calendar statistics...")

        total_cves = len(cve_records)
        total_days = len(daily_data)

        # Calculate date range
        dates = [datetime.strptime(date_key, "%Y-%m-%d") for date_key in daily_data]
        start_date = min(dates) if dates else datetime.now()
        end_date = max(dates) if dates else datetime.now()

        # Calculate averages
        daily_counts = [data["count"] for data in daily_data.values()]
        avg_per_day = np.mean(daily_counts) if daily_counts else 0
        max_per_day = max(daily_counts) if daily_counts else 0
        min_per_day = min(daily_counts) if daily_counts else 0

        # Find peak day
        peak_day_data = max(daily_data.values(), key=lambda x: x["count"]) if daily_data else None

        # Calculate CVSS statistics
        cvss_scores = [record["cvss_score"] for record in cve_records if record["cvss_score"] is not None]
        avg_cvss = np.mean(cvss_scores) if cvss_scores else None

        # Calculate current year statistics
        current_year = datetime.now().year
        current_year_data = {k: v for k, v in daily_data.items() if k.startswith(str(current_year))}
        current_year_cves = sum(data["count"] for data in current_year_data.values())

        statistics = {
            "total_cves": total_cves,
            "total_days_with_data": total_days,
            "date_range": {"start": start_date.strftime("%Y-%m-%d"), "end": end_date.strftime("%Y-%m-%d")},
            "daily_stats": {
                "average_per_day": round(avg_per_day, 2),
                "max_per_day": max_per_day,
                "min_per_day": min_per_day,
                "peak_day": {
                    "date": peak_day_data["date"] if peak_day_data else None,
                    "count": peak_day_data["count"] if peak_day_data else 0,
                },
            },
            "cvss_stats": {
                "average_score": round(avg_cvss, 2) if avg_cvss else None,
                "total_with_scores": len(cvss_scores),
            },
            "current_year": {
                "year": current_year,
                "total_cves": current_year_cves,
                "days_with_data": len(current_year_data),
            },
        }

        return statistics

    def generate_calendar_analysis(self) -> dict[str, Any] | None:
        """Generate comprehensive calendar analysis"""
        logger.info("  📅 Generating calendar analysis...")

        # Load CVE data
        cve_records = self.load_nvd_data()
        if not cve_records:
            logger.error("  ❌ No CVE data available for calendar analysis")
            return None

        # Process daily data
        daily_data = self.process_daily_data(cve_records)
        if not daily_data:
            logger.error("  ❌ No daily data generated")
            return None

        # Calculate statistics
        statistics = self.calculate_statistics(daily_data, cve_records)

        # Prepare calendar data for frontend
        calendar_data = []
        for date_key, data in daily_data.items():
            entry: dict[str, Any] = {
                "date": date_key,
                "value": data["count"],
            }
            # Only include CVSS fields when score data exists (saves ~bytes per entry)
            if "avg_cvss_score" in data:
                entry["avg_cvss"] = data["avg_cvss_score"]
                entry["cvss_count"] = data["cvss_count"]
            calendar_data.append(entry)

        # Sort by date
        calendar_data.sort(key=lambda x: x["date"])

        analysis_result = {
            "generated_at": datetime.now().isoformat(),
            "statistics": statistics,
            "daily_data": calendar_data,
            "metadata": {
                "total_records": len(cve_records),
                "total_days": len(daily_data),
                "data_source": "NVD JSONL",
                "analysis_type": "calendar_heatmap",
            },
        }

        # Save to file
        output_file = self.data_dir / "calendar_analysis.json"
        with open(output_file, "w") as f:
            json.dump(analysis_result, f, indent=2)

        self.write_critical_cves(cve_records, statistics["date_range"]["end"])

        if not self.quiet:
            logger.info(f"  ✅ Generated calendar analysis with {len(calendar_data):,} days of data")
        return analysis_result

    def _read_cache_json(self, name: str) -> Any:
        try:
            with open(self.cache_dir / name, encoding="utf-8") as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError, OSError) as e:
            logger.warning(f"    ⚠️  {name} unavailable for the critical list: {e}")
            return {}

    def write_critical_cves(self, cve_records: list[dict[str, Any]], latest: str) -> None:
        """Write the last 12 months' CVEs worth patching, by publication day, for the Patch Now! table.

        A CVE is listed when it is on CISA KEV, whatever its score, or scores CVSS 9.0
        or higher. CVEs added to KEV in the window are listed even if published before it. Each row carries what the table needs to rank it: KEV dates, EPSS,
        the CVSS vector, what it affects, its weakness, and a fix link. Fields with
        no value are left out to keep the file small.
        """
        kev = {
            v["cveID"]: v
            for v in self._read_cache_json("known_exploited_vulnerabilities.json").get("vulnerabilities", [])
        }
        epss = self._read_cache_json("epss_scores-current.json")
        cna_names = self._read_cache_json("cna_name_map.json")
        try:
            with open(self.base_dir / "data" / "contact_email_mappings.json", encoding="utf-8") as f:
                cna_names.update(json.load(f))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            pass

        listed = [r for r in cve_records if r["cve"] and (r["cve_id"] in kev or (r["display_score"] or 0) >= 9.0)]
        # When NVD's record names no package, OSV.dev often does, through the CVE's GitHub or Go advisory.
        osv_fixes = osv.packages(
            [r["cve_id"] for r in listed if not package_fix(r["cve"])], self.cache_dir / "osv.json", quiet=self.quiet
        )

        days: dict[str, list[dict[str, Any]]] = defaultdict(list)
        # Spellings of each vendor, by lowercase name, counted to pick one per vendor below.
        spellings: dict[str, defaultdict[str, int]] = defaultdict(lambda: defaultdict(int))
        for r in sorted(listed, key=lambda r: r["published"]):
            cve_id, cve = r["cve_id"], r["cve"]

            row: dict[str, Any] = {"id": cve_id, "cvss": r["display_score"]}

            description = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            description = " ".join(description.split())
            row["description"] = description if len(description) <= 160 else description[:159].rstrip() + "…"

            # Affected: NVD's CPE match, then the CNA's own affected entry, then the CNA itself.
            cpes = [
                _cpe_fields(m["criteria"])
                for cfg in cve.get("configurations", [])
                for node in cfg.get("nodes", [])
                for m in node.get("cpeMatch", [])
                if m.get("vulnerable") and m.get("criteria", "").count(":") >= 4
            ]
            # NVD also lists products that bundle the bug (Juniper Junos for ISC BIND), sometimes
            # first, so for a KEV entry take the CPE that names CISA's vendor or product.
            if cve_id in kev and cpes:
                named = _letters(f"{kev[cve_id].get('vendorProject')} {kev[cve_id].get('product')}")
                cpes.sort(key=lambda c: not any(_letters(p) and _letters(p) in named for p in c[3:5]))
            cpe = cpes[0] if cpes else None
            affected: dict[str, Any] = next(
                (a for src in cve.get("affected", []) for a in src.get("affectedData", [])), {}
            )
            if cpe:
                row["vendor"], row["product"] = (p.replace("_", " ") for p in cpe[3:5])
            elif affected.get("vendor") and affected["vendor"].lower() not in ("n/a", "unknown"):
                row["vendor"] = affected["vendor"]
                if affected.get("product") and affected["product"].lower() not in ("n/a", "unknown"):
                    row["product"] = affected["product"]
            else:
                row["vendor"] = CNAAnalyzer.resolve_cna_name(cve.get("sourceIdentifier"), cna_names)
                row["vendor_is_cna"] = True
            row["vendor"] = normalize_vendor(row["vendor"])
            # The CNA's spelling counts even when NVD's lowercase CPE name ("barracuda") won.
            if affected.get("vendor") and affected["vendor"].lower() not in ("n/a", "unknown"):
                cna_vendor = normalize_vendor(affected["vendor"])
                spellings[cna_vendor.lower()][cna_vendor] += 1

            cwe = next(
                (
                    d["value"]
                    for w in cve.get("weaknesses", [])
                    for d in w.get("description", [])
                    if d.get("value", "").startswith("CWE-")
                ),
                None,
            )
            if cwe:
                row["cwe"] = cwe
                if cwe[4:] in CWE_NAMES:
                    row["cwe_name"] = CWE_NAMES[cwe[4:]]

            metrics = cve.get("metrics", {})
            cvss: dict[str, Any] = next(
                (
                    metrics[k][0].get("cvssData", {})
                    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
                    if metrics.get(k)
                ),
                {},
            )
            if cvss:
                row["cvss_version"] = cvss.get("version")
                # v4.0 vectors list every optional metric as X (not defined); drop those.
                row["vector"] = "/".join(p for p in cvss.get("vectorString", "").split("/") if not p.endswith(":X"))

            if cve_id in epss:
                row["epss"] = round(epss[cve_id]["epss_score"], 5)
                row["epss_pct"] = round(epss[cve_id]["epss_percentile"], 4)

            if cve_id in kev:
                row["kev_added"] = kev[cve_id].get("dateAdded")
                row["kev_due"] = kev[cve_id].get("dueDate")
                if kev[cve_id].get("knownRansomwareCampaignUse") == "Known":
                    row["ransomware"] = True

            # NVD tags references only after analysing a CVE, so most new ones have no tags.
            refs = cve.get("references", [])
            for tag, kind in (("Patch", "patch"), ("Vendor Advisory", "advisory")):
                url = next((ref["url"] for ref in refs if tag in ref.get("tags", [])), None)
                if url:
                    row["fix_url"], row["fix_kind"] = url, kind
                    break
            # CISA names the vendor's fix for each KEV entry, where NVD's tags on old CVEs can
            # point at a downstream bulletin (Oracle's patch update for Apache Struts).
            if cve_id in kev and (url := _kev_fix_url(kev[cve_id].get("notes", ""))):
                # It's a patch when NVD tags a page on the same site as one, such as Microsoft's update guide.
                host = urlparse(url).netloc.lower()
                patch = any(
                    "Patch" in ref.get("tags", []) and urlparse(ref["url"]).netloc.lower() == host for ref in refs
                )
                row["fix_url"], row["fix_kind"] = url, "patch" if patch else "advisory"
            row["pkg"] = package_fix(cve)
            if not row["pkg"] and cve_id in osv_fixes:
                row["pkg"] = osv_fixes[cve_id]["pkg"]
                if "fix_url" not in row:
                    row["fix_url"], row["fix_kind"] = osv_fixes[cve_id]["url"], "advisory"
            if row["pkg"]:
                # The prompt quotes the description, so keep all of it.
                row["description"] = description
                # Untagged references still hold the package's advisory or security announcement, such as
                # a GitHub GHSA page, the Go vulnerability database, or an oss-security post.
                if "fix_url" not in row and (
                    url := next(
                        (
                            ref["url"]
                            for pattern in (
                                "/security/advisories/ghsa-",
                                "pkg.go.dev/vuln/",
                                "advisor",
                                "security",
                                "cna.erlef.org",
                                "lists.apache.org",
                                "osv.dev",
                                "golang-announce",
                                "bulletin",
                                "notice",
                                "release",
                            )
                            for ref in refs
                            if pattern in ref["url"].lower()
                        ),
                        None,
                    )
                ):
                    row["fix_url"], row["fix_kind"] = url, "advisory"

            days[r["published"][:10]].append({k: v for k, v in row.items() if v is not None})

        # Spellings that differ only in case ("google", "Google") become the most common
        # capitalized one, so the vendor filter and grouping count them together.
        for rows in days.values():
            for row in rows:
                spellings[row["vendor"].lower()][row["vendor"]] += 1
        canonical = {key: max(names, key=lambda n: (n != n.lower(), names[n], n)) for key, names in spellings.items()}
        for rows in days.values():
            for row in rows:
                row["vendor"] = canonical[row["vendor"].lower()]

        # One file per day (about 16 KB) so the page loads only the day it shows; the
        # whole year is over 5 MB. The index carries the per-day counts.
        day_dir = self.data_dir / "critical"
        day_dir.mkdir(exist_ok=True)
        for day, rows in days.items():
            with open(day_dir / f"{day}.json", "w", encoding="utf-8") as f:
                json.dump(rows, f, separators=(",", ":"), ensure_ascii=False)
        # The table opens on every CVE with a fix, from all days, newest first.
        fixable = [
            {"date": day, **row}
            for day in sorted(days, reverse=True)
            for row in days[day]
            if row.get("fix_url") or row.get("pkg")
        ]
        with open(day_dir / "fixable.json", "w", encoding="utf-8") as f:
            json.dump(fixable, f, separators=(",", ":"), ensure_ascii=False)
        write_month_files(day_dir, fixable, self.since)
        # CVEs published before the window but added to KEV in it, each tagged with its day.
        # Month views list them in the month CISA added them.
        with open(day_dir / "old_kev.json", "w", encoding="utf-8") as f:
            json.dump(
                [{"date": day, **row} for day in sorted(days) if day < self.since for row in days[day]],
                f,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        # Each CVE's day, so a search for an ID the table hides can say where it is.
        with open(day_dir / "ids.json", "w", encoding="utf-8") as f:
            json.dump({row["id"]: day for day in sorted(days) for row in days[day]}, f, separators=(",", ":"))
        with open(self.data_dir / "critical_cves_current_year.json", "w") as f:
            json.dump(
                {
                    "latest": latest,
                    "since": self.since,
                    "kev_as_of": max((v.get("dateAdded", "") for v in kev.values()), default=None),
                    "days": {day: len(rows) for day, rows in days.items()},
                },
                f,
                separators=(",", ":"),
            )

    def generate_current_year_calendar_analysis(self) -> dict[str, Any] | None:
        """Generate current year specific calendar analysis"""
        logger.info("  📅 Generating current year calendar analysis...")

        # Load full analysis first
        full_analysis = self.generate_calendar_analysis()
        if not full_analysis:
            return None

        current_year = datetime.now().year

        # Filter for current year data
        current_year_daily = [
            data for data in full_analysis["daily_data"] if data["date"].startswith(str(current_year))
        ]

        # Calculate current year statistics
        if current_year_daily:
            total_cves = sum(data["value"] for data in current_year_daily)
            avg_per_day = total_cves / len(current_year_daily) if current_year_daily else 0
            max_day = max(current_year_daily, key=lambda x: x["value"]) if current_year_daily else None

            # Calculate CVSS average for current year
            cvss_scores = [data["avg_cvss"] for data in current_year_daily if data.get("avg_cvss") is not None]
            avg_cvss = np.mean(cvss_scores) if cvss_scores else None

            current_year_stats = {
                "year": current_year,
                "total_cves": total_cves,
                "total_days_with_data": len(current_year_daily),
                "average_per_day": round(avg_per_day, 2),
                "peak_day": {"date": max_day["date"] if max_day else None, "count": max_day["value"] if max_day else 0},
                "average_cvss": round(avg_cvss, 2) if avg_cvss else None,
            }
        else:
            current_year_stats = {
                "year": current_year,
                "total_cves": 0,
                "total_days_with_data": 0,
                "average_per_day": 0,
                "peak_day": {"date": None, "count": 0},
                "average_cvss": None,
            }

        current_year_analysis = {
            "generated_at": datetime.now().isoformat(),
            "statistics": current_year_stats,
            "daily_data": current_year_daily,
            "metadata": {
                "year": current_year,
                "total_days": len(current_year_daily),
                "data_source": "NVD JSONL",
                "analysis_type": "current_year_calendar",
            },
        }

        # Save to file
        output_file = self.data_dir / "calendar_analysis_current_year.json"
        with open(output_file, "w") as f:
            json.dump(current_year_analysis, f, indent=2)

        if not self.quiet:
            logger.info(f"  ✅ Generated current year calendar analysis with {len(current_year_daily):,} days")
        return current_year_analysis


if __name__ == "__main__":
    # Test the analyzer
    base_dir = Path(__file__).parent.parent
    cache_dir = base_dir / "data" / "cache"
    data_dir = base_dir / "web" / "data"

    analyzer = CalendarAnalyzer(base_dir, cache_dir, data_dir)

    logger.info("🗓️  Testing Calendar Analysis...")
    comprehensive_analysis = analyzer.generate_calendar_analysis()
    current_year_analysis = analyzer.generate_current_year_calendar_analysis()

    if comprehensive_analysis and current_year_analysis:
        logger.info("✅ Calendar analysis test completed successfully!")
    else:
        logger.error("❌ Calendar analysis test failed!")
