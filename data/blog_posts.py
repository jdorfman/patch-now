"""Blog posts about a CVE, linked in the homepage table's Fix column.

Add one line per post: the CVE ID in capitals, then the post's URL without
tracking tags. The build adds utm_source=patch-now to sourcegraph.com links.
The link shows only while the CVE is in the table (published, or added to
CISA KEV, in the last 12 months, with CVSS 9.0 or higher).
"""

BLOG_POSTS = {
    "CVE-2025-29927": "https://sourcegraph.com/blog/nextjs-cve-2025-29927-find-middleware-bypass",
    "CVE-2026-142748": "https://sourcegraph.com/blog/dotnet-framework-aspnet-cve-2026-142748-find-affected-apps",
}
