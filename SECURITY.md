# Security policy

Patch Now! is a static website, built from public CVE data and served at
https://patch-now.justindorfman.com. It has no accounts, logins, or user data.

## Reporting a vulnerability

Please report security problems privately through GitHub:
**Security → Report a vulnerability** on this repository. Please don't open a
public issue.

I run this project alone, so I'll reply when I can, usually within a week.

## In scope

- The site's code, build, and deployment (this repository and the Cloudflare Worker)
- Anything that lets someone change what the site shows, or run script in visitors' browsers

## Not in scope

- Mistakes in CVE details (scores, descriptions, fixed versions). These come
  from NVD, CISA KEV, and FIRST EPSS. Open a regular issue, or report them to the source.
- Vulnerabilities in the software the site lists. Report those to its vendor.
