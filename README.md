# Patch Now!

Patch Now! shows which critical CVEs came out today and which ones an upgrade can fix. It runs at https://patch-now.justindorfman.com and is built from [CVE.ICU](https://github.com/RogoLabs/cve.icu) by RogoLabs.

## What it serves

- **Home** ranks the last 12 months of exploited and critical CVEs, **Agents** shows how to use Patch Now! from coding agents, and **About** covers sources and credits.
- **For agents:** `/llms.txt` indexes the site. The Markdown views are `/index.md`, `/all.md`, `/months/YYYY-MM.md`, and `/cve/{id}.md`, and the homepage also answers `?format=md` and `Accept: text/markdown`.
- **MCP:** a server at `/mcp` with the tools `whats_new`, `list_cves`, and `get_fix_prompt`, with no sign-in. The Agents page has setup for each client.
- **Feeds and JSON:** Atom feeds at `/feeds/kev.xml` and `/feeds/cves.xml`, and a JSON API under `/api/v1` with no key.

## How it's built and served

`build.py` downloads the data, runs the analysis in `data/`, and renders `templates/` into a static site in `web/`. The "Build and Deploy" workflow rebuilds it daily at 00:25 UTC and on every push to `main`, then deploys it to the `patch-now` Cloudflare Worker (`wrangler.jsonc`). The Worker serves `web/` as static files. Its code in `worker/` runs only for the paths listed in `run_worker_first`, the Markdown views, `/api/*`, and `/mcp`, and reads the same JSON files the pages use. [AGENTS.md](AGENTS.md) has the build, test, and preview commands.

## 📄 License

This project is licensed under the Apache License 2.0, Copyright 2025 RogoLabs - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- [NIST NVD](https://nvd.nist.gov/) for vulnerability data
- [CVE Program](https://www.cve.org/) for CVE identifiers
- [FIRST.org](https://www.first.org/) for EPSS scoring
- [CISA](https://www.cisa.gov/) for KEV catalog
- [Chart.js](https://www.chartjs.org/) for visualizations
- [Jerry Gamblin](https://github.com/jgamblin)
- [RogoLabs](https://rogolabs.net/)
