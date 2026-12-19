"""Blog posts about a CVE, linked in the homepage table's Fix column.

Add one line per post: the CVE ID in capitals, then the post's URL without
tracking tags. The build adds utm_source=patch-now to sourcegraph.com links.
The link shows only while the CVE is in the table (published, or added to
CISA KEV, in the last 12 months, with CVSS 9.0 or higher).
"""

BLOG_POSTS = {
    "CVE-2025-29927": "https://sourcegraph.com/blog/nextjs-cve-2025-29927-find-middleware-bypass",
    "CVE-2026-142748": "https://sourcegraph.com/blog/dotnet-framework-aspnet-cve-2026-142748-find-affected-apps",
    "CVE-2026-143945": "https://sourcegraph.com/blog/nodejs-cve-2026-143945-find-node-26-apps",
    "CVE-2026-140097": "https://sourcegraph.com/blog/vite-cve-2026-140097-find-exposed-dev-servers",
    "CVE-2026-128988": "https://sourcegraph.com/blog/escape2shell-cve-2026-128988-find-php-shell-escaping",
    "CVE-2026-109618": "https://sourcegraph.com/blog/php2shell-patching-php-is-easy-finding-it-is-the-hard-part",
    "CVE-2026-109619": "https://sourcegraph.com/blog/php2shell-patching-php-is-easy-finding-it-is-the-hard-part",
    "CVE-2026-45321": "https://sourcegraph.com/blog/detecting-supply-chain-attacks-at-scale-with-deep-search",
    "CVE-2026-123007": "https://sourcegraph.com/blog/14-cves-an-hour",
    "CVE-2026-123633": "https://sourcegraph.com/blog/14-cves-an-hour",
    "CVE-2026-151070": "https://sourcegraph.com/blog/escape2shell-cve-2026-128988-find-php-shell-escaping",
    "CVE-2026-151113": "https://sourcegraph.com/blog/escape2shell-cve-2026-128988-find-php-shell-escaping",
}
