# BrowseBlock

One Chrome Manifest V3 extension provides local URL phishing analysis, XSS monitoring, credential form checks, redirect protection and Sentry ID verification. BB Web is a separate React 18 application served by FastAPI at http://127.0.0.1:8765/. This setup is for a single user's local Chrome profile. See [AGENTS.md](AGENTS.md) for the codebase map and documentation maintenance instructions.

[മലയാളം Knowledge Base · Modules 2–6](docs/BrowseBlock-Knowledge-Base-ML.md) — detection logic, warnings, blocking, local demos and tests.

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
cd ~/Music/Browse-Block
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

The red B·B logo appears in the Chrome toolbar, the extension popup, and the BB Web header and browser tab. After a logo update, reload the extension in `chrome://extensions` and rebuild BB Web.

1. Open `chrome://extensions` in Chrome 130 or newer, enable **Developer mode**, choose **Load unpacked**, and select the new **extension/** directory. For acceptance testing, use a separate Chrome profile with only the unified extension enabled.
2. In the BrowseBlock popup, select **Scan current tab** on an HTTP(S) page, then **Scan installed extensions**.
3. Choose **Open BB Web**. Reports refresh every five seconds while the dashboard is open. Use **Refresh reports** for an immediate update. **Incident history** shows manual URL scans and automatic high-threat decisions. **XSS Reports** and **Credential Harvesting Reports** show their module findings. **Extension abuse alerts** shows matches from the latest Sentry scan and their Chrome permissions. Read the Sentry attribution in `extension/sentry/LICENSE.md`.
4. To test offline reporting, stop the API, perform a manual scan, restart the API, and refresh the dashboard after the next sync (up to one minute with Chrome running). Browser protection runs independently of the API.

## Report interpretation

**Browser activity** stays fixed below the header on desktop and flows with the page on smaller screens. Four large red glows travel along randomized paths in the dashboard header, two in the popup header, and one per module card. Each glow varies its speed and fades at a different point on its path. A separate red sheen plays once per card flip. The popup displays a radar arc during a scan. Reduced-motion preferences disable these animations. The snapshot shows open tabs, BrowseBlock's local data size, drive capacity and device RAM. Device RAM in use is total capacity minus what Chrome reports as available. **BrowseBlock model memory** measures the byte lengths of the loaded phishing model's numeric buffers. It excludes JavaScript overhead and other extension components. The full process footprint and CPU are available in Chrome Task Manager (**More tools → Task manager**). The card omits drive free space when Chrome does not report it.

Resource totals count completed page resource loads recorded via Resource Timing, such as images and scripts. They accumulate for the current documents across up to 24 accessible HTTP(S) frames per tab. The card lists non-private tabs in window and tab order, with a safety limit of 10,000 rows per snapshot. Sleeping and restricted tabs have a status instead of a guessed count. If a tab was open during an extension reload, BrowseBlock can install the counter on demand and read the entries still buffered by Chrome. Reload that page to start counting from the beginning. No URLs, tab titles, resource names or drive names are saved. Only the latest snapshot is stored. The card displays seven-day counts of recorded **High Threat** and **Sentry ID match** reports by module, regardless of the selected report filters.

Reload the extension to enable activity sampling. Rebuild BB Web and restart FastAPI so it can create the snapshot table, or rebuild the Compose stack.

The Overview shows **Threat detections**, **Warnings shown**, and **Extensions disabled** for the selected filters. **Recent threats** shows up to four high-threat reports and Sentry matches across all modules in the selected period. Selecting a threat opens its evidence in Incident history with **Threats only** enabled. Incident rows and evidence panels label the verdict and the recorded outcome separately.

Module card fronts show their status and high-threat or Sentry count for the selected period, across all modules. Flip a card by hovering, tapping, or pressing Enter or Space when focused to see its tracked actions. **Chrome usage** shows all-time action counts and the BrowseBlock total. Module 1 counts automatic and manual URL scans and on-page warnings shown. Module 10 counts installed-item and permission-warning lookups and disable attempts.

The URL classifier labels a phishing score strictly above 90% as High Threat. After an HTTP(S) page finishes loading, an automatic high-threat verdict displays the warning in that website's tab when warnings are enabled and the existing search exception does not apply. The user can continue on that page or leave it. The page can execute scripts and start requests before the scan and overlay finish; this in-page choice does not prevent those actions. Stored incidents retain the threshold used when they were recorded. The older extension warning page and its one-use override remain readable for in-flight warnings created before an update. Ordinary low-scoring automatic navigations are excluded from report history. Recent scans in the popup cover the current worker lifetime.

The backend uses XGBoost's exact TreeSHAP contributions for the shipped model. Each report contains the model hash, encoded input vector, score and thresholds. Nine features are measured from the address. The remaining 21 take zero defaults. The dashboard identifies these in the explanation. The baseline plus all contributions reconstructs the model log-odds. Scores describe the existing model's predictions. The integration tests check numerical agreement, not detection accuracy.

### On-page threat alerts

Crimson Mist adds light red patches with clear gaps behind the BB Web workspace and inside BrowseBlock's website alerts, module warning dialogs and standalone block screens. The patches drift left to right and stay still when reduced motion is enabled.

On website warnings and standalone block screens, action buttons lift on hover and compress briefly when pressed. Reduced-motion preferences keep the buttons still, and keyboard focus remains visible.

When Modules 1–6 flag a high-threat website finding, BrowseBlock displays a **Malicious content** alert at the top right of the affected HTTP(S) tab. Module 4 uses a BrowseBlock warning screen in the same tab when it intercepts the destination before it loads. The alert identifies the module and tracked action; it does not display a detection count. On a detection or confirmed block, a centered modal covers the site with a translucent backdrop and asks whether to continue or leave. **Continue** restores interaction with the page; **Leave page** returns to the previous page in the same tab. If the tab has no previous page, it opens Chrome’s New Tab page. The warning pauses user interaction while site scripts and network requests can continue. Repeated findings for the same module and action do not reopen the modal on that page. XSS and credential submission warnings use the same translucent backdrop and retain their own action buttons. A credential submission still requires separate review even after choosing Continue on the detection overlay. A later action for that module updates its alert card; the card can be dismissed and disappears after ten seconds. Findings in embedded frames are shown in the tab's top frame. If an already-open tab has no alert receiver after an extension update, BrowseBlock injects that small receiver and retries the notification. These alerts are in-page extension UI; they do not require OS notifications or the BB Web server. They do not contain password, OTP or form values. Reload the extension in `chrome://extensions` after updating it; refresh old tabs if their detection scripts also changed.

The shared alert helper has labels for Modules 7–9 (malicious downloads, email phishing and notification scams). Those modules are still **Planned**; their future detectors must validate and record a finding before calling the helper. Loading the alert UI does not implement detection for them. Alerts require an open HTTP(S) top frame with content-script access; reports remain stored even if the tab navigates before the notification appears.

### Module 2 script protection

On HTTP(S) pages and matching frames, BrowseBlock checks initial and dynamically inserted inline scripts and batches DOM changes. It parses candidate scripts up to 32 KiB with bundled Acorn 8.15.0. Direct flows from URL properties into HTML-writing or evaluation operations, and evaluation of decoded literals, trigger a dismissible warning. An insecure cross-host script reference on HTTPS produces an observation. Normal framework insertions alone do not trigger an alert. Findings are grouped by source and sink within the current route. Static findings describe visible code, including code inside uncalled functions. The observer cannot establish whether code ran or prevent inline execution retroactively. Indirect flows, external script bodies, shadow trees and larger inline scripts are outside this detector's coverage.

Chrome independently blocks script requests for pinned jsDelivr copies of Ledger Connect Kit versions 1.1.5–1.1.7. Rule 1 is scoped to that package and version range. Review provenance before updating the bundled list. [Ledger incident report](https://www.ledger.com/blog/security-incident-report)

Open **XSS Reports** in the BB Web header to see Module 2 findings for the selected period. Each report shows why BrowseBlock flagged the script, the available evidence and the actual outcome. These reports also appear in Incident history. A DNR rule-match event in the unpacked extension records a block. Local warnings and blocking work offline. Reports contain hostnames and categorical evidence. Script bodies, URL queries and form values stay out of the report. The backend interprets the browser's static evidence at ingestion. Module 2 displays **Active** in the registry at the user's request; the updated Chromium fixture and PostgreSQL integration have not yet been verified on the Fedora host.

Module 10 scans installed extensions across the Chrome profile. A Sentry match shows a red **!** on the BrowseBlock toolbar icon and displays **Malicious extension detected** after a manual scan in the extension popup. The badge clears after a scan with zero matches. Module 10 attempts to disable enabled, in-scope extensions whose ID occurs in the packaged Sentry dataset, including entries with policy or unspecified removal reasons. Outcomes distinguish successful disablement, failure, and already-disabled items. The dashboard displays **Safe** and **No abusive extension found** when the latest completed scan returns zero Sentry matches.

#### Module 2 local coffee shop demo

From the repository root run `python3 -m http.server 8080 --bind 127.0.0.1 --directory "XSS attack testing"`. Open http://127.0.0.1:8080/ in Chrome with BrowseBlock loaded. Scan the clean page first, then click **Run XSS test**. Look for a BrowseBlock XSS warning and check the XSS row in **Scan current tab**. **Reset demo** reloads the clean shop and clears the cart. Stop the server with Ctrl+C.

The button inserts a fixed unreachable example for static detection. No page input is executed. The shop cannot confirm detection itself. If reporting is connected, the test may appear in XSS Reports alongside real findings.

### Module 3 credential harvesting checks

On HTTP(S) pages and frames, BrowseBlock inspects form structure, password, username/email and one-time-code field types, the effective form destination (including a submit button's `formaction`), submit method, title and form branding cues, dialogs, and whether the window has an opener. It checks forms added dynamically and observes changes to form action or method. Public Suffix List rules distinguish registrable domains such as `example.co.uk` and privately registered suffixes. A cross-site destination is an indicator; a password form with a username field that sends to another site triggers a warning. Brand/domain mismatch, an explicit password GET form, or an insecure HTTP destination can also trigger one. An ordinary cross-site form with weaker evidence is reported as suspicious without interrupting submission.

High-threat forms are reported when observed. On a native form submission, BrowseBlock checks the effective destination again and shows **Leave page** and **Submit anyway**. An action change while that warning is open requires another review. The warning works with the API stopped. **Submit anyway** records a user choice and a resubmission attempt, not proof that a server received credentials. The report view shows the page and destination hostnames, any recognized brand, the relationship, the backend assessment, and the observed browser outcome.

The local [brand file](extension/modules/credentials/intelligence.json) recognizes Google, Microsoft, GitHub and PayPal. The user-supplied `ALL-phishing-domains.lst` snapshot was imported on December 9, 2026: 498,338 input lines produced 489,304 distinct valid hostnames; 9,033 URL, IP or malformed entries were excluded. Its original SHA-256 and import counts are in the [host manifest](extension/modules/credentials/known_hosts/manifest.json). BrowseBlock checks exact hostnames only, using 64 compressed shards loaded on demand by the extension worker and backend. No full list is injected into each page, and no third-party feed is contacted during browsing. The supplied snapshot's origin and freshness are not independently verified; a match is an indicator, not proof, and an unmatched host stays **Unknown** rather than **Safe**.

To update the host snapshot, run `python3 scripts/import-phishing-hosts.py /path/to/ALL-phishing-domains.lst` with a trusted local source, then reload the unpacked extension and restart FastAPI (or rebuild the Docker stack). The [importer](scripts/import-phishing-hosts.py) validates and regenerates all shards and their manifest. To update brand entries or the committed [Public Suffix List snapshot](extension/modules/credentials/public_suffix_list.dat), run `python3 scripts/build-credential-data.py` as well. The PSL snapshot carries the Mozilla Public License 2.0 notice; refresh it from [publicsuffix.org](https://publicsuffix.org/list/public_suffix_list.dat). The current brand-domain entries are based on [Google account guidance](https://support.google.com/accounts/answer/7299973), [Microsoft sign-in guidance](https://support.microsoft.com/en-us/office/troubleshoot-sign-in-issues-for-support-microsoft-com), [GitHub sign-in guidance](https://docs.github.com/en/account-and-profile/how-tos/account-management/unlinking-your-email-address-from-a-locked-account), and [PayPal safety guidance](https://www.paypal.com/in/cshelp/article/how-do-i-spot-a-fake-fraudulent-or-phishing-paypal-email-or-website---help164). This is a small recognition list, not an exhaustive set of legitimate login providers.

The content script checks only form metadata and a bounded local brand match on the page title, form label and image alt text. It sends only page and destination hostnames to the worker for reputation lookup, preferably before submission. If that lookup is still pending when a user submits, the normal submission waits up to 2.5 seconds for the bundled list, then continues with the available local indicators. It never reads field values. Reports contain hostnames and categorical flags, not URLs, paths, queries, form values, page text, passwords or OTPs. The worker checks the sender and evidence fields; the API rejects any extra Module 3 evidence before persistence. JavaScript can send values through `fetch` or XHR before a native submit listener runs, `form.submit()` bypasses submit events, and closed shadow roots are inaccessible. A window opener or dialog alone does not establish an unexpected or malicious popup. Module 3 is **Active**: the updated Chromium fixture and PostgreSQL integration suite passed on the Fedora host on December 9, 2026.

The extension-origin `POST /api/credentials/assess` accepts the same strict hostname and categorical evidence as Module 3 reports and returns a local assessment without storing it. Ordinary warnings use the browser's local assessment and bundled worker lookup; report ingestion adds `credentialAnalysis` to `/api/history` using the backend's current snapshot. If the backend list changes while the extension is still loaded, a backend assessment may be more current than an offline warning.

The queue persists in extension storage and retries on Chrome alarms. The API accepts report writes from the manifest's fixed extension origin. Dashboard history retains hostnames and model features. Full navigation URLs are used transiently for scanning and tab-specific warnings. The database also contains installed-extension metadata. Run this service on loopback.

PostgreSQL retains incident reports from all modules for seven days. Expired incidents are removed at startup and by an hourly cleanup, and the API and dashboard never return incidents older than seven days. Incident history offers separate **24 hours**, **2 days**, **3 days**, and **7 days** periods. The inventory, browser-activity snapshot and cumulative usage records are separate latest-value data, not report history; Chrome usage totals remain cumulative.

### Module 4 redirect protection

Reload the unpacked extension and refresh existing pages. Rebuild BB Web and restart FastAPI (or rebuild the Compose service). Open **Redirect Reports** for suspicious and high-threat chains, observed hosts, timing, recent interaction, destination score and outcome. The overview card counts assessed chains and tracked actions. No migration is required.

The worker observes HTTP 301/302/303/307/308 with read-only webRequest and correlates top-frame commits with Chrome redirect qualifiers. Static and dynamic refresh declarations provide destination hints. Delayed client navigation can be observed when Chrome labels it as a redirect. Ordinary clicks, exact JavaScript functions and missing intermediate requests cannot be reliably attributed. Correlation is best effort by tab, request and hostname. Up to 20 hops are reused for 30 seconds between commits. Tab state clears on close. Hovering or clicking does not establish safety. Repeated hosts, rapid site changes and HTTPS downgrades alone only produce review findings.

Module 4 shows its own alert card when a redirect destination scores as high threat and URL warnings are enabled for that URL. Listed redirect destinations also raise Module 4 alerts when URL warnings are off. When Modules 1 and 4 both flag a document, both cards can appear and one modal asks whether to continue or leave. Website scripts may already have run. The shared local model briefly caches up to 32 document evaluations in worker memory for 15 seconds. Reports omit raw URLs, queries, form data and script text.

The static DNR rules intercept top-level requests, including direct visits, to 54 exact hosts from the bundled snapshot and send the tab to the extension’s **Malicious content** warning screen before the destination loads. This initial sample selects the first long hyphenated MetaMask-like hostname per matching shard. It is neither comprehensive nor independently verified. Review changes after running `python scripts/build-redirect-rules.py` following a host import. Other listed destinations rely on post-commit detection. The warning screen’s **Leave page** action returns to the previous page, with Chrome’s New Tab page as the fallback. It works independently of rule-match reporting. Unpacked rule feedback records the interception in BB Web as **Blocked**.

For live acceptance use the Playwright setup below and run `BB_PLAYWRIGHT=/tmp/bb-playwright/node_modules/playwright node tests/redirects-browser.cjs`. It substitutes a loopback-only destination in a temporary copy and checks the same-tab warning screen, its previous-page and New Tab exits, rule feedback, and absence of a destination request. The updated screen still needs live Chromium verification on the Fedora host.

### Module 5 clickjacking protection

Reload BrowseBlock and refresh open sites. Open **Clickjacking Reports** in BB Web for iframe layout evidence, host relationship, local reputation and the recorded outcome. The detector samples nine points in the visible iframe rectangle. A nearly transparent frame receiving pointer hits above a visible control triggers the shared warning. Less conclusive combinations are recorded for review. Zero-area frames and pointer-transparent frames are skipped. Sampling can miss small overlaps, animation-only changes and controls inside shadow roots. Embedded content is reported as unknown.

The Module 4 rule generator also creates Module 5 exact-host blocking rules for subframe requests from the same local sample. A confirmed rule match records **Blocked** independently of visual detection. Host reputation uses the local phishing snapshot. Website owners can restrict which origins embed their pages using the CSP response header `frame-ancestors` and, where appropriate, `X-Frame-Options`.

Run the Module 5 browser fixture with `BB_PLAYWRIGHT=/tmp/bb-playwright/node_modules/playwright node tests/clickjacking-browser.cjs` after the Playwright setup below. It checks a visible embed, a dynamically inserted blocked iframe and the warning exit.

### Module 6 cryptojacking detection

Reload the extension and refresh existing tabs. Rebuild BB Web and restart FastAPI, or rebuild Compose. **Cryptojacking Reports** shows the score, observed signals, resource hosts and outcome. Top-level HTTP(S) documents have separate 60-second correlation windows. WebAssembly and observable worker resource metadata contribute context only. A mining-specific signal opens a review finding. An exact pool connection attempt plus a mining client indicator triggers the shared warning. Later signals revise that document’s report. Counts stop at three per indicator. Browser session storage retains up to 128 windows across service-worker restarts.

The initial historical signatures cover the exact Coinhive script path, an inline client constructor pattern and one documented WebSocket proxy endpoint. Only the exact script request has a blocking rule. These indicators describe mining-related use and have limited coverage of modern miners. The detector observes requests and static patterns, including unexecuted code. Page CPU, device temperature, battery drain, user consent, completed mining, embedded-frame compute and unobservable worker activity are unknown. Chrome rule feedback supplies the separate blocked outcome on the unpacked installation. Sources reviewed December 11, 2026: [Unit 42 script analysis](https://unit42.paloaltonetworks.com/unit42-unauthorized-coin-mining-browser/) and [Unit 42 proxy observation](https://unit42.paloaltonetworks.com/caught-in-the-act-from-intrusive-coin-miners-to-scam-websites/).

Run the worker and Python checks below. For live acceptance, use `BB_PLAYWRIGHT=/tmp/bb-playwright/node_modules/playwright node tests/cryptojacking-browser.cjs` with the Playwright setup below. It checks a harmless script, a loopback-only test block and the return to the previous page.

### Module 5 and Module 6 local storefronts

Run each command in its own terminal from the repository root. Stop with Ctrl+C.

```bash
python3 -m http.server 8081 --bind 127.0.0.1 --directory "Clickjacking attack testing"
python3 -m http.server 8082 --bind 127.0.0.1 --directory "Cryptojacking attack testing"
```

With BrowseBlock loaded, compare **Scan current tab** before and after the test. **Reset demo** reloads the shop and clears the bag. Connected BB Web dashboards can include these tests in incident counts.

- **Module 5** at http://127.0.0.1:8081/ — choose **Run Clickjacking test**. Keep the dummy coupon visible. An empty sandboxed frame covers only that control. Expect a High Threat warning. The frame has no action or external destination.
- **Module 6** at http://127.0.0.1:8082/ — choose **Run Cryptojacking test**. Expect **Suspicious** in the cryptojacking row. A comment supplies the static pattern. Inline execution is restricted by CSP. No miner or pool connection runs, so no high-threat modal is expected.

## Add a module

Add its Chrome listeners under `extension/modules/` and register them in `extension/background.js`. Set its name and status in `extension/modules.json`. Use `event()` and `enqueue()` from `reporting.js` to submit its ID, target, verdict, decision reason, action, actual outcome and evidence. Add outcome-specific metrics or detail views to BB Web as needed. For website threats, call the shared alert helper after validating and recording a high-threat action. Target the affected top-level document when its ID is available. Modules 7–9 are planned. QR destinations use Module 1 URL inference.

## Scan current tab

The popup displays the overall verdict above the seven check results. On a warning screen, the filled red button is the recommended action to go back.

Reload BrowseBlock at `chrome://extensions` after an update, then refresh existing tabs. On an HTTP(S) page, open the popup and keep it open during **Scan current tab**. Seven rows summarize page URL phishing, XSS, credential harvesting, clickjacking, malicious redirects, cryptojacking and QR destinations. The highest severity wins. Missing checks, unreadable images or incomplete frame coverage are marked incomplete. A navigation invalidates the result and the popup stops waiting after 20 seconds.

The scan inspects current scripts, form metadata and iframe layout in accessible HTTP(S) frames. Redirects use the top document's observed navigation chain. Mining checks combine current top-frame scripts and the worker's 60-second signal window. This snapshot cannot reconstruct removed content, predict future redirects or guarantee safety. Automatic monitoring continues separately.

Module 1 reads up to 200 image and canvas elements per frame, including loaded offscreen images. Visible top-frame images are also checked automatically. Decoded HTTP(S) URLs are classified locally without opening them or following shortened links. The popup shows hostnames and verdicts. Repeated destinations reuse the document's cached result. Chrome's native QR detector is preferred. The bundled fallback handles clean upright QR images with numeric, alphanumeric or UTF-8 byte data and verifies parity without repairing damage. Rotated, embedded, obscured or stylized codes can be missed. Cross-origin pixel restrictions, unloaded images, images above 16 megapixels and non-web payloads can limit coverage. CSS backgrounds, inline SVG and video are outside this scan.

To check in Chrome, use a page with a same-origin QR image encoding a known HTTPS test URL. Verify the hostname appears without navigation, then replace the image with a blank canvas and rescan. Confirm that the previous destination disappears.

## Verification

```sh
node tests/extension.mjs
node tests/tab-scan.mjs
node tests/browser-activity.mjs
node tests/alerts.mjs
node tests/xss.mjs
node tests/credentials.mjs
node tests/redirects.mjs
node tests/storefronts.mjs
node tests/clickjacking.mjs
node tests/cryptojacking.mjs
npm --prefix dashboard run build
```

The Python tests need the backend dependencies and `httpx2` in the **same Python environment**. On the existing Fedora setup, use the project's Python directly; the system `python` may not have `psycopg`:

```sh
backend/venv/bin/python -m pip install -r backend/requirements.txt httpx2
backend/venv/bin/python -m unittest discover -s tests -v
```

If `backend/venv/bin/python` does not exist, create `.venv` using the setup instructions above, install `httpx2` with `.venv/bin/python -m pip install httpx2`, and use `.venv/bin/python` for the test command. The worker test uses Chrome API doubles and the real model and Sentry dataset. To run the API integration test, set `BB_TEST_DATABASE_URL` to a PostgreSQL connection URL for a role with permission to create schemas. For a native database whose `DATABASE_URL` is already in `.env`, load it and run:

```sh
set -a
source ./.env
set +a
BB_TEST_DATABASE_URL="$DATABASE_URL" backend/venv/bin/python -m unittest discover -s tests -v
```

The test creates and cleans up an isolated schema and checks SHAP agreement, replay ordering, persistence, and inventory snapshots. The API integration test is skipped when `BB_TEST_DATABASE_URL` is unset. Do not paste a database URL containing a password into a report or chat message.

If this command reports `Connection refused` on `127.0.0.1:5433`, start the native Fedora PostgreSQL service with `sudo systemctl start postgresql`, then confirm it accepts connections with `pg_isready -h 127.0.0.1 -p 5433` before rerunning the test. If PostgreSQL uses another port, update `DATABASE_URL` in `.env` to match it.


For the browser acceptance checks, install Playwright and its Chromium browser in a separate temporary directory (these commands need internet access):

```sh
mkdir -p /tmp/bb-playwright
npm --prefix /tmp/bb-playwright install --no-save --package-lock=false playwright
/tmp/bb-playwright/node_modules/.bin/playwright install chromium
BB_PLAYWRIGHT=/tmp/bb-playwright/node_modules/playwright node tests/credentials-browser.cjs
```

To run the Module 2 fixture as well, use `BB_PLAYWRIGHT=/tmp/bb-playwright/node_modules/playwright node tests/xss-browser.cjs`. You can reuse an existing Playwright installation by setting `BB_PLAYWRIGHT` to its absolute package directory. The Module 2 test creates a temporary profile and extension copy, removes the static alert declaration to simulate an older open tab, and substitutes a loopback-only script rule. It checks that the harmless script never reaches the server, a dynamic static-analysis fixture displays a warning, the alert receiver is injected on demand, and both outcomes reach extension storage. The fixture does not contact the listed compromised resource.

The Module 3 fixture starts a loopback-only page with synthetic credentials, copies the extension into a temporary profile, checks the detection overlay and a submission warning before any request, then checks a bundled listed-host match and leaves that page without contacting the listed host. It also verifies the one-time submission choice and stored report privacy. By default it launches Chromium headlessly and deletes its temporary profile when complete. To watch it on a graphical desktop, run `BB_INSPECT=1 BB_PLAYWRIGHT=/tmp/bb-playwright/node_modules/playwright node tests/credentials-browser.cjs`. This opens a visible Chromium window and pauses at the warning; inspect it, then press **Resume** in Playwright Inspector to finish and close the test. Module 3's Node and Python unit checks run without Chromium or PostgreSQL. The API integration suite checks that Module 3 rejects extra evidence, interprets a report including a listed-host assessment, and persists it when `BB_TEST_DATABASE_URL` and `httpx2` are available.
