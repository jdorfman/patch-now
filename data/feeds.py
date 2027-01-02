"""Atom feeds of new KEV additions and newly listed CVEs, and the KEV list they share with the API.

Written from the files write_critical_cves() leaves in web/data/critical/, so the feeds list
exactly the rows the table shows. Entry IDs and dates come from the data, not the build time,
so a rebuild with no new data changes nothing a feed reader sees.
"""

import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from data.blog_posts import BLOG_POSTS


SITE_URL = "https://patch-now.justindorfman.com"
TAG = "tag:patch-now.justindorfman.com"
BATCH_CHANGES = "https://sourcegraph.com/agentic-batch-changes?utm_source=patch-now&utm_medium=feed"
KEV_ENTRIES = 100
DIGEST_DAYS = 14
DIGEST_ROWS = 25


def priority(r: dict[str, Any]) -> tuple[Any, ...]:
    """The table's default order: KEV first (ransomware first, soonest due), then EPSS, then CVSS."""
    tier = 0 if r.get("kev_added") else 1 if (r.get("epss") or 0) >= 0.1 else 2
    return (
        tier,
        not r.get("ransomware"),
        r.get("kev_due") or "9",
        -(r["epss"] if r.get("epss") is not None else -1),
        -(r.get("cvss") or 0),
    )


def _short_date(day: str) -> str:
    d = date.fromisoformat(day)
    return f"{d:%b} {d.day}"


def _what(r: dict[str, Any]) -> str:
    return " ".join(p for p in (r.get("vendor"), r.get("product")) if p)


def _facts(r: dict[str, Any]) -> str:
    facts = [f"CVSS {r['cvss']:.1f}" if r.get("cvss") is not None else "CVSS unscored"]
    if r.get("epss") is not None:
        facts.append(f"EPSS {r['epss'] * 100:.1f}% (higher than {r['epss_pct'] * 100:.1f}% of CVEs)")
    if r.get("cwe_name") or r.get("cwe"):
        facts.append(r.get("cwe_name") or r["cwe"])
    if r.get("ransomware"):
        facts.append("known ransomware use")
    return ", ".join(facts)


def _blog(cve: str) -> str | None:
    url = BLOG_POSTS.get(cve)
    if url and url.startswith("https://sourcegraph.com/"):
        url += f"{'&' if '?' in url else '?'}utm_source=patch-now&utm_medium=feed"
    return url


def _links(r: dict[str, Any]) -> str:
    """The fix, a blog post, and the prompt pitch, as HTML."""
    links = []
    if r.get("fix_url"):
        links.append(f'<a href="{escape(r["fix_url"])}">{"Patch" if r.get("fix_kind") == "patch" else "Advisory"}</a>')
    if blog := _blog(r["id"]):
        links.append(f'<a href="{escape(blog)}">Blog post</a>')
    links.append(f'<a href="{SITE_URL}/?q={r["id"]}">Open in Patch Now</a>')
    html = " · ".join(links)
    if r.get("pkg"):
        html += (
            f"<br>Upgrading {escape(r['pkg']['eco'])} package <code>{escape(r['pkg']['name'])}</code> fixes it: "
            f'<a href="{SITE_URL}/?q={r["id"]}">copy the prompt</a> into '
            f'<a href="{BATCH_CHANGES}">Agentic Batch Changes</a> to fix it in every repo.'
        )
    return html


def _entry(entry_id: str, title: str, updated: str, link: str, content: str, extra: str = "") -> str:
    return (
        "  <entry>\n"
        f"    <id>{escape(entry_id)}</id>\n"
        f"    <title>{escape(title)}</title>\n"
        f"    <updated>{updated}</updated>\n"
        f"    <link href={quoteattr(link)}/>\n"
        f"{extra}"
        f'    <content type="html">{escape(content)}</content>\n'
        "  </entry>\n"
    )


def _feed(name: str, title: str, subtitle: str, entries: list[tuple[str, str]]) -> str:
    """An Atom document; entries are (updated, xml) pairs, newest first."""
    updated = entries[0][0] if entries else "1970-01-01T00:00:00Z"
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<feed xmlns="http://www.w3.org/2005/Atom">\n'
        f"  <id>{TAG},2026:feeds/{name}</id>\n"
        f"  <title>{escape(title)}</title>\n"
        f"  <subtitle>{escape(subtitle)}</subtitle>\n"
        f"  <updated>{updated}</updated>\n"
        f'  <link rel="self" href="{SITE_URL}/feeds/{name}.xml"/>\n'
        f'  <link rel="alternate" href="{SITE_URL}/"/>\n'
        "  <author><name>Patch Now!</name></author>\n"
        f"{''.join(xml for _, xml in entries)}"
        "</feed>\n"
    )


def kev_feed(kev_rows: list[dict[str, Any]]) -> str:
    entries = []
    for r in kev_rows[:KEV_ENTRIES]:
        title = f"{_what(r)}: {r['id']} added to KEV, due {_short_date(r['kev_due'])}"
        content = f"<p>{escape(_facts(r))}.</p><p>{escape(r.get('description', ''))}</p><p>{_links(r)}</p>"
        extra = f"    <category term={quoteattr(r['vendor'])}/>\n" if r.get("vendor") else ""
        if r.get("fix_url"):
            extra += f'    <link rel="related" title="Fix" href={quoteattr(r["fix_url"])}/>\n'
        updated = f"{r['kev_added']}T00:00:00Z"
        entries.append(
            (
                updated,
                _entry(
                    f"{TAG},{r['kev_added']}:kev/{r['id']}", title, updated, f"{SITE_URL}/?q={r['id']}", content, extra
                ),
            )
        )
    return _feed(
        "kev",
        "Patch Now!: new KEV additions",
        "Each CVE CISA adds to its Known Exploited Vulnerabilities list, with its due date and fix.",
        entries,
    )


def cves_feed(days: dict[str, list[dict[str, Any]]], current_month: str) -> str:
    entries = []
    for day in sorted(days, reverse=True)[:DIGEST_DAYS]:
        rows = sorted(days[day], key=priority)
        fixable = [r for r in rows if r.get("fix_url") or r.get("pkg")]
        prompts = sum(1 for r in rows if r.get("pkg"))
        title = f"{_short_date(day)}: {len(rows)} new critical CVE{'' if len(rows) == 1 else 's'}, {len(fixable)} with a fix"
        if prompts:
            title += f", {prompts} with a prompt"
        items = []
        for r in fixable[:DIGEST_ROWS]:
            tag = "in KEV" if r.get("kev_added") else "prompt" if r.get("pkg") else None
            what = f"{r['pkg']['eco']} package {r['pkg']['name']}" if r.get("pkg") else _what(r)
            cvss = f"CVSS {r['cvss']:.1f}" if r.get("cvss") is not None else "unscored"
            items.append(
                f'<li><a href="{SITE_URL}/?q={r["id"]}">{r["id"]}</a> {escape(what)}, {cvss}{", " + tag if tag else ""}</li>'
            )
        more = len(fixable) - len(items)
        tail = [f"{more} more with a fix" if more else "", f"{len(rows) - len(fixable)} without a fix yet"]
        month = day[:7]
        page = f"{SITE_URL}/" if month == current_month else f"{SITE_URL}/?month={month}"
        content = (
            f"<ul>{''.join(items)}</ul>" if items else ""
        ) + f'<p>{escape(", ".join(t for t in tail if t))}. <a href="{page}">See them in Patch Now</a>.</p>'
        if prompts:
            content += (
                f'<p>Fix the package CVEs in every repo with <a href="{BATCH_CHANGES}">Agentic Batch Changes</a>.</p>'
            )
        updated = f"{day}T23:59:59Z"
        entries.append((updated, _entry(f"{TAG},{day}:cves", title, updated, page, content)))
    return _feed(
        "cves",
        "Patch Now!: new critical CVEs",
        "One entry a day: the CVEs published that day with CVSS 9.0 or higher, those with a fix first.",
        entries,
    )


def write_feeds(web_dir: Path, today: date | None = None) -> None:
    """Write data/critical/kev.json, feeds/kev.xml, and feeds/cves.xml under web_dir."""
    critical = web_dir / "data" / "critical"
    with open(web_dir / "data" / "critical_cves_current_year.json", encoding="utf-8") as f:
        since = json.load(f)["since"]
    today_iso = (today or datetime.now(UTC).date()).isoformat()

    days: dict[str, list[dict[str, Any]]] = {}
    for path in critical.glob("[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].json"):
        with open(path, encoding="utf-8") as f:
            days[path.stem] = [{"date": path.stem, **r} for r in json.load(f)]

    # Every KEV addition in the window, newest first, then by priority within a day.
    kev_rows = sorted(
        (r for rows in days.values() for r in rows if r.get("kev_added", "") >= since),
        key=lambda r: (_desc(r["kev_added"]), priority(r)),
    )
    with open(critical / "kev.json", "w", encoding="utf-8") as f:
        json.dump(kev_rows, f, separators=(",", ":"), ensure_ascii=False)

    # Digests cover finished UTC days in the window: today's list can still grow with a later build.
    listed = {day: rows for day, rows in days.items() if since <= day < today_iso}
    feeds = web_dir / "feeds"
    feeds.mkdir(exist_ok=True)
    (feeds / "kev.xml").write_text(kev_feed(kev_rows), encoding="utf-8")
    (feeds / "cves.xml").write_text(cves_feed(listed, today_iso[:7]), encoding="utf-8")


def _desc(day: str) -> tuple[int, ...]:
    """Sorts ISO dates newest first inside an ascending key."""
    return tuple(-int(p) for p in day.split("-"))
