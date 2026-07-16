# ThreatLens

A dark-mode dashboard UI for an AI-powered website vulnerability scanner, wired up to a real FastAPI backend — no mock data.

## Stack

- React 19 + TypeScript
- Vite 8
- Tailwind CSS v4 (CSS-based theme tokens, no config file needed)
- Framer Motion (page/element transitions, hover states, animated gauges)
- Recharts (risk-score-over-time chart, built from real scan history)
- Lucide React (icons)
- Radix UI primitives (`Slot`, `Progress`) + `class-variance-authority` for the component variant system

## Getting started

```bash
npm install
cp .env.example .env    # set VITE_API_BASE_URL if your backend isn't on localhost:8000
npm run dev              # start local dev server (http://localhost:5173)
npm run build             # type-check + production build to /dist
npm run preview           # preview the production build
```

You'll also need the FastAPI backend running (`uvicorn app.main:app --reload`), with its CORS
`allow_origins` including `http://localhost:5173` (Vite's dev port). See `backend-patch/main.py`
for the corrected origins list — the original only allowed `:3000`.

## Backend contract

This frontend talks to exactly the three endpoints exposed by `backend/app/routers/scans.py`. There
is no "list all targets" or global-stats endpoint on the backend, so the dashboard is scoped to one
target at a time rather than showing platform-wide numbers.

| Method | Path                          | Used for                                      |
|--------|-------------------------------|------------------------------------------------|
| POST   | `/api/v1/scans/{domain}`      | Running a new scan (`ScanConsole`)              |
| GET    | `/api/v1/scans/{scan_id}`     | Loading one scan's full detail                  |
| GET    | `/api/v1/targets/{domain}/scans` | Scan history + risk-score trend for a target |

Recently-scanned domains are remembered per-browser in `localStorage` (`src/lib/storage.ts`) purely
as a navigation convenience — the backend has no concept of "recent domains" itself.

### Assumptions worth checking against your actual scan results

- `overall_score` is treated as a **risk** score (0–100, lower is better) since `scan_service.py`
  wasn't available to confirm this — flip the bands in `src/lib/utils.ts` (`riskBand`) if it's
  actually a security/grade score where higher is better.
- `severity` and `status` are free-text strings on the backend (no enum in `models.py`), so the UI
  normalizes common variants (`"Critical"`, `"crit"`, etc.) and falls back gracefully on anything
  unrecognized — see `normalizeSeverity` / `statusTone` in `src/lib/utils.ts`.
- `open_ports` entries are rendered defensively (`port`, `service` if present) since their exact
  shape isn't pinned down by `schemas.py` beyond `List[Dict[str, Any]]`.

## Structure

```
src/
  components/
    ui/            Base primitives: Button, Card, Badge, Input, Progress, Skeleton
    layout/         Sidebar (recent targets), Topbar (active target + API status)
    dashboard/      ScanConsole, ScanStatRow, VulnerabilitySummary, VulnerabilityTable,
                     NetworkDetails, RiskScoreGauge, ScanHistoryChart, ScanHistoryTable,
                     DashboardSkeleton, EmptyState
  lib/
    api.ts          Typed fetch client for the 3 real backend endpoints
    storage.ts       localStorage helpers for the recent-domains list
    utils.ts         cn(), formatting, severity/status/score normalization
  types/index.ts    Types mirroring backend/app/schemas.py exactly
  index.css         Tailwind v4 @theme design tokens (colors, radii, shadows, fonts)
  App.tsx           Orchestrates all API calls and dashboard state
```

## Design system

All color, radius, and shadow tokens live in `src/index.css` under `@theme`:

- Background `#0B1020` / `#111827`, cards `#171F2F`, borders `rgba(255,255,255,0.08)`
- Accent `#4F8CFF`, success `#22C55E`, warning `#F59E0B`, critical `#EF4444`
- 16–20px radii, glass surfaces via `backdrop-filter`, soft layered shadows
- Inter for UI text, Inter Tight for display/numeric headings, JetBrains Mono for data/IDs
