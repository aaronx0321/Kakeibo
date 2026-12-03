# Kakeibo

Personal expense tracker running on Cloudflare Workers.

- `src/worker.js`: Worker (auth, data API, Durable Object `Store`)
- `public/`: the app (`index.html`, icons, merchant logos)
- `wrangler.jsonc`: Worker config
- `log_expense.py`: CLI to log expenses to the online app (needs `KAKEIBO_LOG_KEY`)

Pushing to `main` deploys automatically through Cloudflare Workers Builds.
Secrets (`PASSCODE`, `LOG_KEY`) live in Cloudflare, never in this repo. Expense data is not stored here.

Deploy log: first automatic deploy via Workers Builds, 2026-12-04.

Only pushes to `main` deploy. Other branches trigger a preview build (`wrangler preview`), which fails because previews are not configured, so push fixes straight to `main`.
