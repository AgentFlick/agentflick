# AgentFlick website

Static English landing page: `index.html` + `img/`. No build step. Open `index.html` locally to preview.

The bars of the last round name their records of `eval/ledger.jsonl` in `data-stopped` and `data-done`, and `eval/tests/test_site.py` compares them, as it does the
bars of the models and the length of every bar. The other numbers are typed by hand; the notes below the bars link to their sources.

## Deploy (GitHub Pages)

`.github/workflows/pages.yml` publishes this folder on every push to `main` that touches `site/`.

1. Repo **Settings → Pages → Source: GitHub Actions**.
2. Private repo: Pages needs GitHub Pro / Team (Student Developer Pack gives Pro). Otherwise make the repo public.

## Custom domain

Domain: `agentflick.dev`

With the Actions workflow a `CNAME` file is not used; set the domain in **Settings → Pages → Custom domain**, then add
DNS records at the registrar:

- Apex (`agentflick.dev`): four `A` records → `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`
- `www`: `CNAME` → `agentflick.github.io`

Then tick **Enforce HTTPS** once the certificate is issued.
