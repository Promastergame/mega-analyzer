# Local website inspector

From a clean checkout, first install dependencies and build the website:

```sh
npm ci --prefix web/site-check --ignore-scripts
rustup target add wasm32-unknown-unknown
python scripts/build_web_site.py --output .tmp/site/release
node web/site-check/dev-server.mjs
```

Open http://127.0.0.1:8788/site-check. `SITE_CHECK_RELEASE_DIR` selects another
built release directory. Missing or invalid build metadata produces a startup
message explaining how to rebuild, before accepting requests.
`SITE_CHECK_PORT` changes the local port. The server binds only to loopback.
The local server serves current UI files, the previously verified file-analysis
WASM release, and inspection relay endpoints. It prefers `.tmp/site/release`,
then `dist/web`, followed by older verified releases, and keeps prior fingerprinted assets
available to existing tabs. It never publishes anything.

The local process no longer performs target inspection or screenshot-provider
requests. Both endpoints relay only to the HTTPS service configured through
`SITE_CHECK_BACKEND_URL`, or the ignored local `.backend.json` file. Without that service they return
`503 remote_backend_required`, without outbound HTTP or target DNS queries.
Service failures never fall back to a local inspection. Redirects of the relay
request are rejected. Browser cookies, headers and files are not forwarded;
the service receives only the target URL in a JSON body.

The ordinary `analyzer --web` server also serves these relay endpoints.
Set `SITE_CHECK_BACKEND_URL=https://mega-analyzer.netlify.app` before starting it.
(The `.lol` custom domain is an alias for the same Netlify deployment, but
some AV web filters block it on fresh-cheap-TLD reputation alone — the
Netlify default origin is the canonical backend URL.)
It uses the environment setting only (not `.backend.json`), rejects service
redirects and forwards only the URL, with a 55-second timeout, three concurrent
requests and a 6 MiB response limit. Its existing Host, Origin and token checks
protect both endpoints. Without a backend it returns the same explicit 503.

Run `npm test --prefix web/site-check` for HTTP, relay, UI lifecycle and dev
startup regressions. Native Chromium fixtures remain opt-in through
`SITE_CHECK_TEST_CHROME`.

The isolated API is prepared with `python scripts/stage_site_check_backend.py`
in `.tmp/site-check-cloud-api`. It contains only serverless API functions and
their dependency manifests; it contains no analyzer UI, WASM engine, private
project history or user samples. This standalone staging folder is not deployed.
The production functions are exported with the website and published through
the existing Netlify project at `https://mega-analyzer.netlify.app`
(alias: `https://mega-analyzer.lol`). The local
`.backend.json` points to that HTTPS origin; restart after changing the setting.

This separates the visitor's IP from the target site's requests. The service
still receives the URL, and a personalized token in a link can identify its
recipient. The feature must not be described as a guarantee of anonymity.

The deployed Netlify browser module uses the browser's
fresh default profile instead of a second incognito context under single-process
Chromium. Puppeteer and Chromium stay external in the deployment bundle. Those
changes passed controlled fixtures and real Netlify captures for Example Domain
and YouTube. Chromium sockets use an unusable proxy; intercepted GET requests
are fulfilled by the public-address-validated, DNS-pinned Node client. The
capture observes six seconds of automatic activity, with six concurrent
requests, a 100-request limit and a 32 MiB transfer budget. Scripts may be up to
16 MiB and stylesheets up to 4 MiB. POST, WebSocket, popup and download activity
is blocked. Native capture failures can use Microlink or Thum.io from Netlify;
those fallback images do not claim to include a native browser request log.

Requests now contains the current page requests and resources discovered in
its HTML: scripts, stylesheets, images and frames. Resources are fetched as bytes
without executing JavaScript, with public-address checks on each redirect,
four concurrent fetches, at most 24 initial resources and a nine-second window.
Responses keep their method, address, status and timing. This is an HTTP
inspection, not a browser XHR/WebSocket log. Archive lookup and historical
urlscan logs are no longer part of the default inspection or visible report.
Clear cancels pending work, drops the report and image, and focuses the address
field. A dedicated `site-check` root class prevents style collisions with the
analyzer's existing `.sc` settings cards.
Changing a hostname to `www` within the same registered domain is no longer a
cross-domain observation. TLS facts are taken from a verified HTTPS handshake.

## Design direction and audit

Product: a website dossier for checking a public link before opening its page.
Character: precise, readable, investigative.
World: a security workbench with network routes and domain records.
Moments: the observed route and the real remote screenshot.
Signature: numbered route steps with per-hop evidence.

The prior UI had 10–11 px text, a large empty screenshot panel, decorative
arrow glyphs, visible implementation caveats, a narrow desktop column, and raw
registry-status paragraphs. The redesign keeps the analyzer's brand and theme.
It uses a wider workbench, a 4 px spacing rhythm, 12–16 px detail text, calm
surfaces, one action color, consistent SVG icons, compact initial states,
collapsible evidence, translated labels, screenshot enlargement and HTML/JSON
exports. The screenshot and route provide the visual detail; no fake scores or
sample data appear in a real inspection response.

Spacing, color, icons, copy, typography, layout, details, visuals and motion were
applied in that order. No decorative arrow prefix or looping decorative
animation remains. Design method: Unslop by Damir Sokolovsky
([@heydamir](https://x.com/heydamir)), CC BY 4.0; the skill source is
`C:/Users/79129/.agents/skills/unslop/SKILL.md`.
