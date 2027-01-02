# Patch Now!

Patch Now! is Justin Dorfman's test project built from CVE.ICU. Never open pull requests or post links that open one. Push only to `main` on `github.com/jdorfman/patch-now`. `rogolabs/cve.icu` and the old fork `jdorfman/cve.icu` (archived) are read-only.

## Keep a fresh clone current

The site is static, and a new orb previews whatever `web/` holds in Git, without building. So a change is not visible in a new orb until its generated output is pushed too.

- When you change `templates/`, `web/static/`, or a script in `data/` that writes `web/data/`, rebuild and commit the generated `web/*.html` and `web/data/` files in the same commit as the change.
- After a full build, commit the refreshed `web/data/` files and the tracked `data/cache/` snapshots in their own commit, titled "Refresh data through YYYY-MM-DD", so feature commits stay readable.

## Commands

- Setup: `.agents/setup` (Python 3.13 venv in `.venv`)
- Preview: `amp orb service start cve-icu --command 'cd web && python3 -m http.server $PORT --bind 127.0.0.1' --portal`
- Re-render pages only: `.venv/bin/python -c "from build import CVESiteBuilder; CVESiteBuilder(quiet=True).generate_html_pages()"`
- Full build with today's data, about 10 minutes: `.venv/bin/python build.py`
- Tests: `.venv/bin/python -m pytest tests -q`
- Lint: `.venv/bin/ruff check . && .venv/bin/ruff format --check .`

Run the tests and lint yourself before pushing.

## Deploy

`.github/workflows/deploy.yml` builds daily at 00:25 UTC, on every push to `main`, and by hand,, then runs `wrangler deploy`, which serves `web/` from the `patch-now` Cloudflare Worker at https://patch-now.justindorfman.com (see `wrangler.jsonc`). The first build of each UTC day also commits "Refresh data through YYYY-MM-DD". The deploy needs the `CLOUDFLARE_API_TOKEN` repository secret. A push reaches the live site when its run finishes, about 10 minutes later; follow it with `gh run list -R jdorfman/patch-now`.
