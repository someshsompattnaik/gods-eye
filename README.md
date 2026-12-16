# GOD'S Eye — Threat Intelligence & CVE Monitor

A Vercel-hosted **Threat Intelligence Aggregator**, **Daily Critical CVE / CISA KEV / EPSS Monitor**, and **IP Triage Console** with personal accounts, password reset emails, manual API key management, and PostgreSQL persistence.

Made With Love By Somesh Som Pattnaik.

## Databases & Where Data Is Stored

All persistent data lives in **Neon Serverless PostgreSQL** (configured via `DATABASE_URL` and managed with Drizzle ORM):

| Table | Scope | Purpose |
| :--- | :--- | :--- |
| `users` | Per User | User name, email, contact info, `scrypt` salted password hash |
| `user_api_keys` | Per User | User's own API keys encrypted with **AES-256-GCM** |
| `password_reset_tokens` | Per User | SHA-256 hashed 30-minute password reset tokens |
| `watchlists` | Per User | Custom vendor/product/CPE alerting rules |
| `cve_alerts` | Per User | Triggered CVE matches for watchlists |
| `ip_enrichments` | Per User | Cached IP triage results & verdicts |
| `audit_logs` | Per User | Analyst action log |
| `cves` | Global | NVD 2.0 CVEs + CISA KEV + FIRST EPSS scores |
| `iocs` | Global | ThreatFox, URLhaus, Feodo Tracker, and Spamhaus DROP IOCs |
| `sync_runs` | System | Cron cursor state & sync history |

- **Upstash Redis** stores short-lived external API caches and rate-limit quota counters.
- **Local Dev Mode:** If `DATABASE_URL` is not set yet during local development, accounts, password reset tokens, and encrypted API keys fall back to `.godseye-dev.json` (gitignored).

## Local Setup

1. Copy `.env.example` to `.env.local` and set `DATABASE_URL`, `AUTH_SECRET`, and (for welcome & password-reset emails) `RESEND_API_KEY`.
2. Push schema to Neon PostgreSQL:
   ```bash
   npx drizzle-kit push
   ```
3. Run locally:
   ```bash
   npm run dev
   ```
   Open `http://localhost:3000`, click **Create Account**, and configure your API keys in **Account** / **API Keys & Settings**.
