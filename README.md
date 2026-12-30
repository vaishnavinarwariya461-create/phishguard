# PhishGuard — Phishing URL Risk Analyzer

PhishGuard is a full-stack web application built for **PS 01 – PhishGuard** that analyzes URLs for phishing indicators, computes an explainable risk score (`0–100`) and risk classification (`Low`, `Medium`, `High`, `Critical`), persists scan history per authenticated user, and enforces strict authentication and session revocation.

## Key Features

- **Minimal, Responsive White-Theme Dashboard (React + Vite)**
  - Clean single-purpose URL analyzer with sample quick-tests, inline validation, and scheme assistance.
  - Visual Risk Score gauge (`0–100`), Risk Level badge, parsed URL anatomy breakdown, detected security signals, and actionable recommendations.
  - Persistent **Analysis History** with risk-level filtering, hostname/URL search, deep-linked scan reports (`/dashboard/scans/:scanId`), re-analyze, and delete actions.
- **URL Analysis Engine (TypeScript / Hono)**
  - Strict URL validation (`http://` and `https://`, malformed host/whitespace/control-char rejection, non-HTTP scheme blocking).
  - Multi-rule heuristic detection:
    - Unencrypted HTTP transport
    - Raw IPv4 / obfuscated IP hostnames
    - Embedded `@` userinfo authority spoofing
    - Punycode / IDN homograph detection (`xn--` / non-ASCII)
    - URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, etc.)
    - High-abuse TLDs (`.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.zip`, `.mov`, `.top`, `.click`, etc.)
    - Brand impersonation and leetspeak typosquatting detection
    - Deep subdomain nesting, phishing/urgency keywords, excessive hyphens, heavy percent-encoding, double-slash paths, external redirect query parameters, non-standard ports, executable download extensions, and high domain entropy
- **Database Integration (`Users`, `URL_Analysis`, `Sessions`)**
  - Relational SQL schema with `Users` and `URL_Analysis` tables (see [`db/migrations/0001_init.sql`](db/migrations/0001_init.sql) for D1/SQLite and [`db/postgres_schema.sql`](db/postgres_schema.sql) for PostgreSQL/Supabase with RLS policies).
- **Secure Authentication & Route Protection**
  - Registration and login with **PBKDF2-SHA256** (`100,000` iterations, random 16-byte per-user salt) and constant-time comparison (`crypto.subtle.timingSafeEqual`).
  - **HMAC-SHA256** signed session tokens stored in `HttpOnly; SameSite=Lax` cookies (`Secure` on HTTPS), backed by a server-side `Sessions` table.
  - Protected frontend dashboard routes (`/dashboard`, `/dashboard/scans/:scanId`) and protected API routes (`/api/auth/me`, `/api/analyze`, `/api/scans`, `/api/scans/:id`).
  - Strict user isolation: every scan query and deletion scopes by `user_id` from the verified session.
  - Secure logout revokes the session row in the database (`revoked_at`) and clears the cookie, preventing token replay.

## Project Structure

```text
phishguard/
├── db/
│   ├── migrations/0001_init.sql   # D1 / SQLite schema (Users, URL_Analysis, Sessions)
│   └── postgres_schema.sql        # Supabase / PostgreSQL schema + RLS policies
├── backend/
│   ├── src/
│   │   ├── analysis/urlAnalyzer.ts
│   │   ├── auth/crypto.ts
│   │   ├── auth/session.ts
│   │   ├── db/adapter.ts
│   │   ├── db/nodeSqlite.ts
│   │   ├── db/repository.ts
│   │   ├── app.ts                 # Hono API routes
│   │   ├── server.ts              # Node.js runtime entrypoint
│   │   └── worker.ts              # Cloudflare Workers entrypoint
│   └── tests/
│       ├── urlAnalyzer.test.ts
│       └── api.test.ts
├── frontend/
│   └── src/
│       ├── api/client.ts
│       ├── components/
│       ├── context/AuthContext.tsx
│       └── pages/
└── wrangler.jsonc                 # Cloudflare Workers + Static Assets + D1 config
```

## Local Development (Node.js)

Requires **Node.js >= 22.5** (uses built-in `node:sqlite`).

1. Install dependencies:
   ```bash
   npm --prefix backend install
   npm --prefix frontend install
   ```
2. Run backend tests and frontend build:
   ```bash
   npm test
   ```
3. Build frontend and start the Node.js server (serves API + built frontend on `http://localhost:3001`):
   ```bash
   npm --prefix frontend run build
   npm start
   ```
   Or run backend and Vite frontend dev server concurrently in two terminals:
   ```bash
   npm run dev:backend
   npm run dev:frontend
   ```

## Live Deployment

- **Production URL**: https://phishguard.cs-group-neeraj.workers.dev
- **Architecture**: Cloudflare Workers (`backend/src/worker.ts`) + Workers Static Assets (`frontend/dist`) + Cloudflare D1 (`phishguard-db`)
