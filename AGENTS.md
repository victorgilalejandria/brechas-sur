# Radar Brechas — Repository Guidelines

## Overview

**Radar Brechas** (`https://radarbrechas.com.ar`) is an open-source, Astro static-first citizen registry of security breaches and data leaks in Argentina and South America.

- **Public Repo:** `https://github.com/victorgilalejandria/brechas-sur`
- **Git Object Format:** **SHA-256** (`--object-format=sha256`). Keep this repository on SHA-256; do not convert or re-initialize as SHA-1.
- **Stack:** Astro (static output in `dist/`), TypeScript, optional Cloudflare Worker (`worker/index.ts`, `worker/wrangler.toml`) for `POST /mcp` and `POST /api/aviso`.

## Key Files & Directories

- `data/brechas/*.json` — Curated public-source breach records.
- `src/lib/catalog.ts` — Site metadata (`SITE.url`, `SITE.repoUrl`), regional regulators/CERTs, data guides, and labels.
- `src/lib/types.ts` & `src/lib/breaches.ts` — Data schema and loaders.
- `src/data/south-america-map.ts` & `src/components/SouthAmericaMap.astro` — Natural Earth 110m South America choropleth map.
- `src/data/tip-public-key.json` & `scripts/keygen.mjs` — Client-side AES-256-GCM + RSA-OAEP encrypted tip box.
- `scripts/verify-data.mjs` — Strict dataset validator (runs in CI via `.github/workflows/ci.yml`).
- `scripts/test-build.mjs` — Post-build verification for all routes, detail pages, JSON/CSV exports, RSS, and sitemap.

## Rules & Conventions

1. **Strict Source URL Policy:** Every source in `data/brechas/*.json` MUST be a direct HTTPS URL to a specific public article, official advisory, or report. Root-only URLs (`/`, `/es/`, `/en/`, `/pt/`), `.onion` addresses, and links to leaked data/dumps are forbidden and rejected by `scripts/verify-data.mjs`.
2. **Never Commit Secrets or Private Infrastructure:** Never commit `private-key.pem`, `.env*` files, credentials, or private local-network details.
3. **Always Verify Before Pushing:**
   ```bash
   npm run verify
   npm run check
   npm run build
   npm test
   ```
