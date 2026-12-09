# BrowseBlock agent instructions

Read this file and [README.md](README.md) before changing BrowseBlock. Follow the links below to the relevant source and tests. Treat the files in this checkout as the source of truth for current behavior.

## Maintain project context

- Update the relevant documentation in the same change whenever behavior, configuration, setup, data sources, API contracts, or verification steps change.
- Keep setup, commands, and user-facing behavior in [README.md](README.md). Keep entry points, cross-component contracts, and maintenance instructions here. Link to the implementation when details are likely to change.
- If work spans sessions, record durable decisions, migration requirements, and verification gaps in the relevant docs before handing off. Record what was verified separately from planned work. Keep passwords, local connection strings with secrets, browser data, and routine session logs out of repository docs.
- Before finishing, check that documented paths, commands, and behavior agree with the current checkout. Run the checks relevant to your change and report any checks you could not run.

## Codebase map

| Area | Files to read |
| --- | --- |
| Chrome Manifest V3 extension | [manifest.json](extension/manifest.json) defines permissions, the extension key, and UI entry points. [background.js](extension/background.js) registers the active modules and report retry alarm. [modules.json](extension/modules.json) gives the dashboard its module names and statuses. |
| Extension UI | [popup.html](extension/popup.html) and [popup.js](extension/popup.js) expose scans and the dashboard. [options.html](extension/options.html) and [options.js](extension/options.js) control URL warnings. [warning.html](extension/warning.html) and [warning.js](extension/warning.js) handle the interstitial. [palette.css](extension/palette.css) supplies shared styles. |
| Module 1 URL phishing | [module.js](extension/modules/url/module.js) wires navigation, manual scans, warnings, and reporting. [features.js](extension/modules/url/features.js) encodes URLs, and [inference.js](extension/modules/url/inference.js) evaluates the bundled [XGBoost model](extension/modules/url/model.json). [explain.py](backend/explain.py) generates TreeSHAP explanations for reports. |
| Module 2 cross-site scripting | [content.js](extension/modules/xss/content.js) observes scripts, [detector.js](extension/modules/xss/detector.js) analyzes their syntax trees, and [module.js](extension/modules/xss/module.js) queues findings. Module 2 owns [rules.json](extension/modules/xss/rules.json), the manifest content scripts and DNR configuration. [xss.py](backend/xss.py) interprets bounded evidence. |
| Module 10 extension abuse | [module.js](extension/modules/inventory/module.js) reads Chrome management metadata, checks in-scope extension IDs against [ids.json](extension/sentry/ids.json), attempts to disable enabled matches, and reports outcomes. [risk-analysis.mjs](extension/modules/inventory/risk-analysis.mjs) calculates permission exposure. Dataset attribution is in [LICENSE.md](extension/sentry/LICENSE.md). |
| Reporting and persistence | [reporting.js](extension/reporting.js) queues extension reports in Chrome storage and posts them to the local API. [app.py](backend/app.py) validates and stores reports and serves the API and built dashboard. [db.py](backend/db.py) owns connection settings, schema initialization, and database compatibility. |
| BB Web | [main.jsx](dashboard/src/main.jsx) renders the overview, incident history with XAI, and extension abuse alerts. [styles.css](dashboard/src/styles.css) styles the dashboard. [vite.config.js](dashboard/vite.config.js) proxies development API requests to FastAPI. |
| Verification | [extension.mjs](tests/extension.mjs) exercises the worker against simulated Chrome APIs. [test_api.py](tests/test_api.py) checks report ingestion, explanations, and persistence using an isolated PostgreSQL schema. [README.md](README.md#verification) lists the commands. |

## Cross-component contracts

- When integrating a module, add a `Module N` comment at the start of its source files and at the start of its sections in shared source and tests. Use the file’s native comment syntax. Record module ownership for strict JSON files in the codebase map. In [manifest.json](extension/manifest.json), the navigation permission and warning options support Module 1, and the `management` permission supports Module 10. [modules.json](extension/modules.json) lists all modules.
- Modules 1 and 10 are active. Module 2 runs on HTTP(S) pages and is labeled Testing pending live Chromium and PostgreSQL acceptance. The worker retry, static detector, DOM simulation and dashboard build passed. The browser acceptance check needs loopback sockets. The database integration suite needs PostgreSQL and the test client dependency listed in README. Promote the registry entry after both live checks pass. The module registry tracks the planned modules. When adding a module, follow the registration and reporting steps in [README.md](README.md#add-a-module).
- Keep URL feature order and encoding aligned with the bundled model. A model update must be compatible with both browser inference and backend TreeSHAP, which checks the model hash and score before explaining a report.
- The manifest key determines the extension origin that FastAPI accepts for `POST /api/reports`. Report IDs and revisions support retries and prevent stale updates. Inventory is the latest snapshot. Keep older stored payloads and queued reports in mind when changing the schemas or dashboard.
- BB Web reads `/api/modules`, `/api/history`, `/api/inventory`, and `/api/usage`. Usage snapshots contain cumulative action counts per installation and are deduplicated by revision. It refreshes data every five seconds while open. Extension abuse alerts show Sentry matches and their Chrome permissions and host permissions. The no-match state appears after a completed scan.
- PostgreSQL handles all persistence. [compose.yaml](compose.yaml) runs PostgreSQL and serves BB Web on host loopback port `8765`. The [Dockerfile](Dockerfile) builds the dashboard and packages it with FastAPI. Native PostgreSQL uses `DATABASE_URL`. The API integration test uses `BB_TEST_DATABASE_URL`.
