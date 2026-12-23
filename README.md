# SD APPS — Marketplace starter

This is a working **starter project**, not a live website yet. It includes:
- Responsive public marketplace pages and app search
- Developer registration/login
- APK upload with size/type checks and SHA-256 recording
- Admin approval gate: only approved APKs are listed/downloadable
- Basic sitemap.xml and robots.txt routes

## Run locally
1. Install Node.js 20 or newer.
2. Copy `.env.example` to `.env`.
3. Set a long random `SESSION_SECRET`, a unique `ADMIN_EMAIL`, and a strong `ADMIN_PASSWORD`.
4. Run `npm install`, then `npm start`.
5. Open `http://localhost:3000`.

The first admin user is created from `ADMIN_EMAIL` and `ADMIN_PASSWORD` when the database is first initialized. Keep `.env` private.

## Before public launch
- Buy/register `sdapps.com` if available, then point DNS to a hosting provider.
- Deploy behind HTTPS. Set `PUBLIC_BASE_URL=https://sdapps.com`.
- Use persistent private storage for `uploads/` and `data/`; do not deploy to ephemeral storage.
- Add a production-grade malware scanning pipeline and verify APK signing certificates/package metadata before approval. The included upload checks are **not** malware detection.
- Add CSRF protection, secure cookie-based sessions, email verification, password reset, audit logs, backups, monitoring, and a privacy policy/terms/takedown process.
- Configure upload limits and storage quotas for your host.
- Review every APK and its permissions before approving. Never approve unknown or suspicious files.
- Test downloads, range requests, backups, and restore before launch.

## Important
The project does not register a domain, create hosting, scan APKs for malware, or make the site appear in Google immediately. Google indexing requires the site to be publicly reachable and discoverable; submit `/sitemap.xml` through Google Search Console after launch.
