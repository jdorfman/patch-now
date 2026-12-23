"""Package fixes from OSV.dev for CVEs whose NVD record names no package.

OSV's own record for a CVE lists only Git commits, but its aliases point to advisories
that name a registry package and its fixed versions: GitHub (GHSA), Go (GO), PyPI
(PYSEC), RustSec, Drupal, and the Erlang Ecosystem Foundation (EEF). Lookups are
cached in data/cache/osv.json, which the daily data commit keeps, so an hourly build
asks only about new CVEs and rechecks each old one about once a week.
"""

from __future__ import annotations

import json
import re
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from typing import Any

import requests


try:
    from data.logging_config import get_logger
except ImportError:  # pragma: no cover - depends on how the module is imported
    from logging_config import get_logger  # type: ignore[no-redef]

logger = get_logger(__name__)


# OSV ecosystem names for the registries the site's prompt supports.
ECOSYSTEMS = {
    "npm": "npm",
    "PyPI": "PyPI",
    "Maven": "Maven",
    "Go": "Go",
    "crates.io": "Cargo",
    "RubyGems": "RubyGems",
    "Packagist": "Composer",
    "NuGet": "NuGet",
    "Hex": "Hex",
}
# Alias prefixes whose records name registry packages. Distro advisories (ALSA, SUSE, …) don't.
ALIASES = ("GHSA-", "GO-", "PYSEC-", "RUSTSEC-", "DRUPAL-", "EEF-")
VERSION = re.compile(r"v?\d+(\.\d+)*([-+.][0-9A-Za-z.-]+)?")
# Go pseudo-versions name a commit, not a release a manifest can require.
PSEUDO = re.compile(r"\d{14}-[0-9a-f]{12}$")
API = "https://api.osv.dev/v1/vulns/"


def _get(vuln_id: str) -> dict[str, Any] | None:
    """One OSV record, None when OSV has no such ID. Raises on network errors."""
    r = requests.get(API + vuln_id, timeout=20)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    result: dict[str, Any] = r.json()
    return result


def _version_key(v: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", v)]


def package(record: dict[str, Any]) -> dict[str, Any] | None:
    """The first package in a supported registry with fixed versions, merging all its entries.

    GitHub lists a package once per version line (Next.js has four entries), so every
    entry for the chosen package adds its fixed versions.
    """
    chosen: tuple[str, str] | None = None
    fixed: list[str] = []
    for a in record.get("affected", []):
        p = a.get("package", {})
        eco = ECOSYSTEMS.get(p.get("ecosystem", "").split(":")[0])
        if not eco or not p.get("name") or (chosen and chosen != (eco, p["name"])):
            continue
        found = [
            e["fixed"]
            for r in a.get("ranges", [])
            if r.get("type") != "GIT"
            for e in r.get("events", [])
            if "fixed" in e
        ]
        found = [
            f for f in found if VERSION.fullmatch(f) and f.strip("v0.") and not PSEUDO.search(f) and f not in fixed
        ]
        if found:
            chosen = (eco, p["name"])
            fixed += found
    if not chosen:
        return None
    return {"eco": chosen[0], "name": chosen[1], "fixed": sorted(fixed, key=_version_key)}


def _advisory(record: dict[str, Any]) -> str:
    """The record's advisory page, else its OSV page."""
    url = next((r["url"] for r in record.get("references", []) if r.get("type") == "ADVISORY"), None)
    return url or f"https://osv.dev/vulnerability/{record['id']}"


def lookup(cve_id: str) -> dict[str, Any]:
    """The cache entry for one CVE: its package and advisory, or an empty miss."""
    record = _get(cve_id) or {}
    for vuln_id in [cve_id, *(a for a in record.get("aliases", []) if a.startswith(ALIASES))]:
        rec = record if vuln_id == cve_id else _get(vuln_id)
        if rec and (pkg := package(rec)):
            return {"pkg": pkg, "url": _advisory(rec)}
    return {}


def _stale(cve_id: str, entry: dict[str, Any], today: date) -> bool:
    """Rechecked after 7 to 13 days, spread by ID so each build rechecks about a seventh."""
    age = (today - date.fromisoformat(entry["checked"])).days
    return age >= 7 + zlib.crc32(cve_id.encode()) % 7


def packages(cve_ids: list[str], cache_file: Path, quiet: bool = True) -> dict[str, dict[str, Any]]:
    """Package fixes for these CVEs by ID, from the cache or OSV. Unreachable OSV keeps the cache."""
    today = date.today()
    try:
        cache: dict[str, dict[str, Any]] = json.loads(cache_file.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        cache = {}
    todo = [i for i in cve_ids if i not in cache or _stale(i, cache[i], today)]

    def fetch(cve_id: str) -> tuple[str, dict[str, Any] | None]:
        try:
            return cve_id, lookup(cve_id)
        except requests.RequestException:
            return cve_id, None

    failed = 0
    with ThreadPoolExecutor(16) as pool:
        for cve_id, entry in pool.map(fetch, todo):
            if entry is None:
                failed += 1
            else:
                cache[cve_id] = {"checked": today.isoformat(), **entry}
    if todo and not quiet:
        logger.info(f"    🔎 OSV: checked {len(todo) - failed:,} CVEs, {failed:,} unreachable")
    # One CVE per line, sorted, so the daily data commit's diff shows what changed.
    cache_file.write_text(
        "{\n" + ",\n".join(f"{json.dumps(k)}: {json.dumps(cache[k])}" for k in sorted(cache)) + "\n}\n"
    )
    return {i: cache[i] for i in cve_ids if cache.get(i, {}).get("pkg")}
