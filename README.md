# BrowseBlock

One Chrome Manifest V3 extension provides local URL phishing analysis, XSS monitoring and Sentry ID verification. BB Web is a separate React 18 application served by FastAPI at http://127.0.0.1:8765/. This setup is for a single user's local Chrome profile. See [AGENTS.md](AGENTS.md) for the codebase map and documentation maintenance instructions.

## Start with Docker

Use Docker Desktop with Linux containers on Windows or macOS, or Docker Engine with the Compose plugin on Linux. Start Docker and run this from the project root in PowerShell, Command Prompt, or a terminal:

```sh
docker compose up --build --wait
```

Open [BB Web](http://127.0.0.1:8765/) once Compose reports the services healthy. Docker builds the React dashboard and runs FastAPI and PostgreSQL. You only need Chrome on the host to load the unpacked `extension/` folder. If a native BB Web server already uses port `8765`, stop it before starting Compose.

```sh
docker compose logs -f web
docker compose stop
docker compose up --wait
```

Use the first command to follow the server logs, the second to stop the stack, and the third to start it again after a stop or reboot. Pressing **Ctrl+C** while following logs exits the log viewer. Run the build command again after changing the dashboard or backend. After editing extension code, reload BrowseBlock in `chrome://extensions`.

The stack publishes BB Web on loopback and keeps PostgreSQL on the Compose network. It uses a local development password by default and stores reports in the `postgres_data` volume. Your native PostgreSQL reports remain in the native database. To choose a different password for a fresh Docker volume, set `BB_DOCKER_DB_PASSWORD` in `.env` before the first start and use URL-safe characters such as letters and digits.

## Run without Docker

From the project root, build the dashboard and install the API dependencies. Use Node 22.12+ and Python 3.11+.

```sh
npm --prefix dashboard ci
npm --prefix dashboard run build
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r backend/requirements.txt
```

### Start BB Web with native PostgreSQL

Run these commands in a new Bash terminal after closing the previous server or rebooting. If you created `.venv` using the setup above, use `source .venv/bin/activate` in place of the activation command below.

```sh
cd ~/Music/BrowseBlock
source backend/venv/bin/activate
set -a
source ./.env
set +a
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8765
```

The project-root `.env` must define `DATABASE_URL` for an existing database and a role that can create tables in its target schema. For the Fedora setup on port `5433`, the URL has the form `postgresql://browseblock:YOUR_PASSWORD@127.0.0.1:5433/browseblock`.

When Uvicorn prints **Application startup complete**, open [BB Web](http://127.0.0.1:8765/). Keep the terminal open while using BB Web. Press **Ctrl+C** to stop it. An existing dashboard build can be reused after a reboot.

If Uvicorn reports a connection refusal, run `pg_isready -h 127.0.0.1 -p 5433`. If it reports **no response**, start the native PostgreSQL service and rerun the startup commands. Use the port from your `DATABASE_URL` if it differs.

If your terminal is already inside `BrowseBlock/backend/` with the virtual environment active, pass the project root to Uvicorn explicitly. This uses the same database configuration as the project-root command.

```sh
python -m uvicorn backend.app:app --app-dir .. --host 127.0.0.1 --port 8765
```

## Load the Chrome extension

1. Open `chrome://extensions` in Chrome 130 or newer, enable **Developer mode**, choose **Load unpacked**, and select the new **extension/** directory. For acceptance testing, use a separate Chrome profile with only the unified extension enabled.
2. In the BrowseBlock popup, select **Scan current tab** on an HTTP(S) page, then **Scan installed extensions**.
3. Choose **Open BB Web**. Reports refresh every five seconds while the dashboard is open. Use **Refresh reports** for an immediate update. **Incident history** shows manual URL scans and automatic high-threat decisions. **Extension abuse alerts** shows matches from the latest Sentry scan and their Chrome permissions. Read the Sentry attribution in `extension/sentry/LICENSE.md`.
4. To test offline reporting, stop the API, perform a manual scan, restart the API, and refresh the dashboard after the next sync (up to one minute with Chrome running). Browser protection runs independently of the API.

## Report interpretation

The Overview shows each protection module in its own card, with a bright green indicator for active modules. **Chrome usage** shows all-time counts of tracked module actions and the BrowseBlock total. Module 1 counts automatic and manual URL scans and warning and override redirect attempts. Module 10 counts installed-item and permission-warning lookups and disable attempts. These counters measure action volume. Usage data contains aggregate counts and starts when the updated extension is loaded.

The URL classifier labels a phishing score strictly above 90% as High Threat. Automatic scans can open a warning for that verdict when warnings are enabled and the existing search exception or one-use override does not apply. Stored incidents retain the threshold used when they were recorded. A warning request and the warning page acknowledgement share an incident ID. A later override references the prior warning. Ordinary low-scoring automatic navigations are excluded from report history. Recent scans in the popup cover the current worker lifetime.

The backend uses XGBoost's exact TreeSHAP contributions for the shipped model. Each report contains the model hash, encoded input vector, score and thresholds. Nine features are measured from the address. The remaining 21 take zero defaults. The dashboard identifies these in the explanation. The baseline plus all contributions reconstructs the model log-odds. Scores describe the existing model's predictions. The integration tests check numerical agreement, not detection accuracy.

### Module 2 script protection

On HTTP(S) pages and matching frames, BrowseBlock checks initial and dynamically inserted inline scripts and batches DOM changes. It parses candidate scripts up to 32 KiB with bundled Acorn 8.15.0. Direct flows from URL properties into HTML-writing or evaluation operations, and evaluation of decoded literals, trigger a dismissible warning. An insecure cross-host script reference on HTTPS produces an observation. Normal framework insertions alone do not trigger an alert. Findings are grouped by source and sink within the current route. Static findings describe visible code, including code inside uncalled functions. The observer cannot establish whether code ran or prevent inline execution retroactively. Indirect flows, external script bodies, shadow trees and larger inline scripts are outside this detector's coverage.

Chrome independently blocks script requests for pinned jsDelivr copies of Ledger Connect Kit versions 1.1.5–1.1.7. Rule 1 is scoped to that package and version range. Review provenance before updating the bundled list. [Ledger incident report](https://www.ledger.com/blog/security-incident-report)

Open **XSS Reports** in the BB Web header to see Module 2 findings for the selected period. Each report shows why BrowseBlock flagged the script, the available evidence and the actual outcome. These reports also appear in Incident history. A DNR rule-match event in the unpacked extension records a block. Local warnings and blocking work offline. Reports contain hostnames and categorical evidence. Script bodies, URL queries and form values stay out of the report. The backend interprets the browser's static evidence at ingestion. Module 2 runs while the registry displays **Testing**, pending live browser and database acceptance.

Module 10 attempts to disable enabled, in-scope extensions whose ID occurs in the packaged Sentry dataset, including entries with policy or unspecified removal reasons. Outcomes distinguish successful disablement, failure, and already-disabled items. The dashboard displays **Safe** and **No abusive extension found** when the latest completed scan returns zero Sentry matches.

The queue persists in extension storage and retries on Chrome alarms. The API accepts report writes from the manifest's fixed extension origin. Dashboard history retains hostnames and model features. Full navigation URLs are used transiently for scanning and tab-specific warnings. The database also contains installed-extension metadata. Run this service on loopback.

## Add a module

Add its Chrome listeners under `extension/modules/` and register them in `extension/background.js`. Set its name and status in `extension/modules.json`. Use `event()` and `enqueue()` from `reporting.js` to submit its ID, target, verdict, decision reason, action, actual outcome and evidence. Add outcome-specific metrics or detail views to BB Web as needed. Modules 3–9 are planned. QR decoding is a later Module 1 feature.

## Verification

```sh
node tests/extension.mjs
node tests/xss.mjs
python -m pip install httpx2
python -m unittest discover -s tests -v
npm --prefix dashboard run build
```

The worker test uses Chrome API doubles and the real model and Sentry dataset. To run the API integration test, set `BB_TEST_DATABASE_URL` to a PostgreSQL connection URL for a role with permission to create schemas. The test creates and cleans up an isolated schema and checks SHAP agreement, replay ordering, persistence, and inventory snapshots. The API integration test is skipped when that variable is unset.


For the Module 2 browser acceptance check, use a Playwright installation with its bundled Chromium installed. Set `BB_PLAYWRIGHT` to the absolute path of the installed Playwright package if it is outside the project's Node module search path, then run `node tests/xss-browser.cjs`. The test creates a temporary profile and extension copy and substitutes a loopback-only script rule. It checks that the harmless script never reaches the server, a dynamic static-analysis fixture displays a warning, and both outcomes reach extension storage. The fixture does not contact the listed compromised resource.
