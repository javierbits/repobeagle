# RepoBeagle

![RepoBeagle: Don't clone what you haven't sniffed.](assets/banner.png)
![RepoBeagle](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/javierbits/repobeagle/repobeagle/badge.json) — this repository's own badge, published and signed by the `self-scan` workflow it ships (`.github/workflows/self-scan.yml`, generated with `repobeagle init`).

[![Agent skill](https://img.shields.io/badge/🤖_Agent_skill-SKILL.md_%C2%B7_MCP_server-007EC6)](skill/SKILL.md) [![Grok bot](https://img.shields.io/badge/🤗_Grok_bot-paste_a_repo_link-7867C7)](https://x.ai/bot/bTuuNK785OULBheQ5rPZ-) [![Live index](https://img.shields.io/badge/📊_Live_index-precomputed_verdicts-2EA44F)](https://repobeagle.javierbits.com/) [![License](https://img.shields.io/badge/⚖️_License-Apache--2.0-F5C2E7)](LICENSE) [![Follow @javierbits on X](https://img.shields.io/badge/𝕏_Follow_@javierbits-000000?logo=x&logoColor=white)](https://x.com/javierbits) [![Support on Ko-fi](https://img.shields.io/badge/☕_Support_on_Ko--fi-FF5E5B?logo=kofi&logoColor=white)](https://ko-fi.com/javierbits)

**Use it as a Grok Bot:** [Get the RepoBeagle bot](https://x.ai/bot/bTuuNK785OULBheQ5rPZ-) and paste any repo link to get a safety verdict.

**Check what a repository, package or model can do before you use it.** RepoBeagle
shows the decision for your requested action, the evidence behind it and any gaps.
Default scans are static. Optional execution and tracing require separate consideration.

## Try a local example

From this checkout with Python 3.11 or newer, inspect a synthetic npm package.

```bash
python3 -m repobeagle scan tests/fixtures/trap-npm --consumer --action install --no-docker --no-trust --no-osv
```

Expect exit 2. The scanner reads the files without running their install scripts.

```text
INSTALL · BLOCK
  Path · package.json:8 invokes [declared] → scripts/setup.js:5 reads [inferred]
```

For consumer scans, **ALLOW** (0) applies only to the requested action and its
conditions. **REVIEW** (1) requires a decision, **BLOCK** (2) stops the action,
**INSUFFICIENT** (3) means evidence is missing, and exit 4 indicates an error.
Treat risk colors as a separate summary. Even a GREEN scan can lack installation evidence.

## Install

Use `./install.sh` for the Docker scanner on Linux or macOS. Light mode uses
`pipx install .` and available host tools. CI checks the installed CLI in
`packaging-macos`. For offline builds see `tools/build_binary.sh` and the
[installation guide](REFERENCE.md#install-dgx-spark--any-linux-arm64-or-x86_64).

| Task | Command |
| --- | --- |
| Assess opening a checkout | `repobeagle scan . --consumer --action open` |
| Scan a GitHub repo shorthand | `repobeagle scan owner/repo --json report.json` |
| Verify a distribution in quarantine | `repobeagle get npm:is-number@7.0.0 --inventory` |
| Preview a runner request | `repobeagle run --consumer --dry-run -- npx -y cowsay@1.6.0` |
| Discover supported clients | `repobeagle protect` |
| Check your scanner installation | `repobeagle doctor` |
| Rehash local inventory | `repobeagle status --check` |

An [optional action judge](REFERENCE.md#optional-action-judge) can escalate a
consumer review to a block using scanner-owned action/rule meanings and categories
(never raw code, paths or secrets). It cannot authorize an action.
`BEAGLE_JUDGE_FORMAT=vllm` opts in to vLLM structured outputs, and
`repobeagle judge-bench` runs the offline balanced labeled benchmark (real
endpoints require explicit `--live` or `--url`).

## Use it as an agent skill

Read [skill/SKILL.md](skill/SKILL.md), review [client setup and enforcement limits](docs/protection.md)
and use `repobeagle protect --out beagle-config` to generate templates in a fresh directory.
Nothing is enabled by exporting templates. The [MCP configuration](skill/mcp.json)
exposes tools agents can call. It does not intercept unrelated operations.

## More information

- [Command reference](REFERENCE.md) and [security policy](SECURITY.md)
- [Safety release notes](docs/safety-release-notes.md) and [privacy](PRIVACY.md)
- [Local benchmark results](docs/benchmark-linux-arm64.json)

## Privacy: telemetry and trackers

<details>
<summary>Show the full privacy rule table and examples</summary>

A repo that is safe to run is not necessarily safe to *use*. The `telemetry` check reports who a repo phones home to, statically, from code, manifests and configs (no network, no repo code executed). Each finding is one vendor/endpoint with the first `file:line`, the number of hits and the rule id naming the kind:

| Rule id | What it means | Severity |
|---|---|---|
| `telemetry-session-replay` | records what you do (clicks, keystrokes, forms, page content): Clarity, Hotjar, FullStory, LogRocket, Smartlook, Mouseflow, Lucky Orange, Highlight, OpenReplay, Datadog RUM, Contentsquare, Quantum Metric, Glassbox, Medallia, rrweb, Sentry Replay (`replaysSessionSampleRate`), PostHog Replay (`disable_session_recording: false`) | high/medium |
| `telemetry-ads` | advertising/attribution pixels and SDKs with per-device IDs: Meta, TikTok, LinkedIn, X/Twitter, Pinterest, Reddit, Microsoft UET, **Google AdSense/Ad Manager**, Criteo, Taboola, Outbrain, Amazon Ads, Snap, **AdRoll**, **Quora Pixel**, AppsFlyer, Adjust, Branch | high/medium |
| `telemetry-crash` | uploads stack traces and payloads, often file paths, env and request data: Sentry, Bugsnag, Rollbar, Raygun, Honeybadger, Airbrake, Exceptionless, Crashlytics, Application Insights, Backtrace, **Instabug**, **Embrace** | medium |
| `telemetry-analytics` | page views, events and persistent IDs: Google Tag Manager (`GTM-*`), Google Analytics/gtag, Firebase Analytics, tracking pixels (`1x1`, `width=1 height=1`), Plausible, Umami, Matomo/Piwik, Fathom, GoatCounter, Simple Analytics, Cloudflare/Vercel Analytics/Speed Insights, Segment, Mixpanel, Amplitude, PostHog, Heap, Countly, Adobe, Yandex Metrica, Baidu, WordPress Stats, Snowplow, RudderStack, Pendo, Optimizely, VWO, HubSpot, Klaviyo, Braze, OneSignal, Customer.io, Tealium, Mailchimp, Intercom, tracking pixels | medium/low |
| `telemetry-apm` | spans, logs or metrics are exported: **OpenTelemetry (OTEL/OTLP)**, Datadog APM (incl. `datadog*.yml`), New Relic, Elastic APM, Honeycomb, Dynatrace, Instana, AppSignal, Grafana Faro, **Sentry Tracing** (`tracesSampleRate`) | medium/low |
| `telemetry-devtool` | build/CLI tools that report usage: Next.js, Nuxt, Astro, Gatsby, Turbo, Angular CLI, .NET CLI, Homebrew, HashiCorp checkpoint, Scarf | low |
| `telemetry-identify` | SDK calls that attach a user identity/attributes: `.identify()`, `.alias()`, `setUserId`/`setUserEmail`/`setUserProperties` (and snake_case `set_user*`), `Sentry.setUser`/`sentry_sdk.set_user`; the vendor then links events to that person; only reported when a telemetry vendor is detected | low |

OTEL is reported at medium: the SDK alone sends nothing, but once an exporter endpoint (OTLP, HTTP, gRPC) is configured, traces/logs can leave the machine. Vendor names in code comments, test sources (`tests/`, `__tests__/`, `spec/`, `*.test.*`, `*.spec.*`), translation catalogs (`locales/`, `i18n/`), generated code (`generated/`, `gen/`), `CODEOWNERS`/`AUTHORS`/licence files and vendor-table definitions (tuples like `("analytics", "Plausible", …)`) are not counted as usage; prose is only scanned for opt-outs. Bare dependency names in manifests (`sentry = "0.31"` in `Cargo.toml`) are recognized. Each finding also distinguishes an opt-out **handled in code** from one only **documented** (which may be ignored) (`DO_NOT_TRACK`, `NEXT_TELEMETRY_DISABLED`, `TELEMETRY_OPTOUT`, `DISABLE_TELEMETRY`, `--no-telemetry`, `telemetry: false`, `navigator.doNotTrack`, `CHECKPOINT_DISABLE`, …) or nothing at all. Config files count too (`sentry.properties`, `datadog*.yml`). Lockfiles are read for **transitive** telemetry: a vendor pinned only as a dependency gets one `low` finding marked `(transitive)`, and is suppressed when the repo itself references it. Go module paths (`go.sum`), scoped npm names and composer paths are matched by their final path segment. Prose (`.md/.mdx/.rst/.adoc`) is only used to detect opt-outs, because "an alternative to Sentry" is not a dependency.

Severity follows privacy impact, so a default `balanced` scan goes YELLOW when a repo has analytics/crash reporting; session replay or ad pixels make a `strict` scan RED.

### Other privacy signals

| Rule id | What it flags | Severity |
|---|---|---|
| `android-cleartext` | `android:usesCleartextTraffic="true"` in `AndroidManifest.xml` or `cleartextTrafficPermitted="true"` in a network security config: the app permits plaintext HTTP | medium |
| `ios-cleartext` | `NSAllowsArbitraryLoads`/`NSExceptionAllowsInsecureHTTPLoads` enabled in a plist: App Transport Security permits plaintext HTTP | medium |
| `ios-tracking-declaration` | iOS privacy manifest plus ad/analytics SDKs: info when `NSPrivacyTracking` is declared, low when the manifest omits it | info/low |
| `android-permission` | `AndroidManifest.xml` permissions (`uses-permission` and `uses-permission-sdk-23`) that read user data: precise/background location, camera, microphone, contacts, SMS, call log, storage, ad ID (`AD_ID`/`AD_ADSERVICES_AD_ID`), Privacy Sandbox ad topics/attribution (`ACCESS_ADSERVICES_*`), nearby Wi-Fi devices, calendars, Bluetooth, all installed apps; Android 14 user-selected photo access is `info`, and permissions limited by `android:maxSdkVersion` are downgraded with a note. Benign ones (`INTERNET`, `VIBRATE`, …) are ignored | high/medium/low by data sensitivity |
| `android-feature` | `AndroidManifest.xml` `<uses-feature>` hardware declarations (`android.hardware.camera`, `microphone`, `location`, `bluetooth`, `nfc`, …) that imply the capability is used | info |
| `android-queries` | `AndroidManifest.xml` `<queries>` package visibility (Android 11+): other installed apps and `<intent>` handlers this app can discover | info |
| `extension-permission` | browser-extension `manifest.json`: `<all_urls>`/`*://*/*`/wildcard-host access, `optional_host_permissions`, `content_scripts` on every page, plus sensitive APIs (`cookies`, `history`, `tabs`, `webRequest`, `bookmarks`, `downloads`, `clipboardRead`, `geolocation`, …); benign `storage`/`alarms`/`contextMenus`/`activeTab` are `info` | high/medium/low |
| `extension-resource` | browser-extension `web_accessible_resources`: files exposed to `<all_urls>` (any site can load them and detect the extension) are `low`, site-scoped exposure `info` | low/info |
| `extension-connectable` | browser-extension `externally_connectable`: `<all_urls>` lets any website message the extension (`low`), listed sites only `info` | low/info |
| `insecure-endpoint` | `http://`/`ws://` requests to real remote hosts (plaintext), skipping local/LAN/CGNAT hosts, reference URLs in comments (line-leading or inline), XML namespace/schema identifiers, web.archive.org historical URLs, docs/test fixtures and translation catalogs (those are `info`); plaintext references that are not a request in that line are `low` | medium/low |
| `cookie-write`, `cookie-flags` | `document.cookie =` writes, the js-cookie `Cookies.set/remove` API (its `{secure, sameSite}` options are checked), `Set-Cookie` headers (reads via `.get()` excluded) and framework setters (`set_cookie(`, `res.cookie(`, `setcookie(`, `setCookie(`) missing `HttpOnly`/`Secure`/`SameSite` (header-flag matching is case-insensitive and the title names the missing flag); JS cookies are checked for `Secure`/`SameSite` only, `__Host-`/`__Secure-` cookie names must carry their required flags (a prose mention is ignored), and `Partitioned`/CHIPS is noted as positive `info` | low/info |
| `browser-storage` | `localStorage`/`sessionStorage` writes (methods and direct property assignment) and `indexedDB`: persistent client-side identifiers | info |
| `third-party-cdn` | assets loaded from third-party font/CDN hosts (Google Fonts, Bunny, Fontshare, jsDelivr, unpkg, …: they see your IP and the page URL) | low |
| `third-party-embed` | `<iframe>`/`<embed>`/`<object>` (via `src` or `data`) pointing at another host (video/audio are media): it runs third-party code, sees your IP and can set its own cookies; `info` when `sandbox`ed or `credentialless` | low/info |
| `iframe-allow` | an embedded frame delegates `camera`, `microphone`, `geolocation`, clipboard, display-capture, USB/serial, … via `allow=` (origins included when specified; also when the iframe tag is split across lines) | medium |
| `third-party-form` | `<form action="https://other">` including tags split across lines: user input is posted to a third party (own/related domains are excluded, like other endpoint rules) | low |
| `form-method` | `<form method="get">` containing password/email/phone inputs: the values end up in the URL (Referer, access logs, history) | low |
| `third-party-script` | `<script src="//other">` (incl. inline `<script>` ESM imports) or `import … from "https://other"`: executable third-party code (info for known CDNs); own/related domains are skipped | low/info |
| `third-party-preconnect` | `<link rel="preconnect">`/`dns-prefetch` to another host: the browser opens a connection (IP, TLS) before any consent or request | low/info |
| `third-party-media` | `<img>`/`<video>` (incl. `poster`, also tags split across lines)/`<source>`/`<audio>` (including `srcset`) and CSS `url()` assets from another host (own/related domains are classified as first-party): they see your IP and page URL; known CDNs are `info`, unknown hosts `low`; `@import` stays `third-party-stylesheet` | low/info |
| `third-party-stylesheet` | `<link rel="stylesheet">` or CSS `@import` from another host: it sees your IP/referrer and pulls fonts/images from its servers; known CDNs `info`, unknown `low` | low/info |
| `third-party-preload` | `<link rel="preload"/"prefetch"/"modulepreload">` from another host (with `as=script`/`as=style` classified as script/stylesheet): fetches bytes before needed, revealing your IP early | low/info |
| `cookie-lifetime` | cookies with `Max-Age`/`Expires` (RFC 1123, ISO 8601, unix epoch) or js-cookie `expires:` days over one year (`low`) or under it / session-scoped / already expired / deleted (`info`) | low/info |
| `consent-manager` | OneTrust/Optanon (`cookielaw.org`, `otSDKStub`), Cookiebot, Osano, CookieYes, Klaro, tarteaucitron, Didomi, Usercentrics, Iubenda, Sourcepoint, TrustArc, CookiePro, Fides, CookieFirst, Civic (`civicuk.com`), … (positive signal: tracking should be gated on consent) | info |
| `external-endpoint` | inventory of remote hosts in code/config/HTML, including `ws://`/`wss://` sockets and protocol-relative `//host/…`; known platforms/registries/CDNs are `info`, unknown third parties are `low`; URL values (`new URL(...)`, Swift `URL(string:)`/`URL(…)`) are `info`; asset hosts inside `src`/`srcset`/`poster`/`action`/`href` (stylesheet/preload/preconnect link tags) are reported by the specific rule instead of as generic external endpoints; comments (including inline `# …` / `// …`), docs/test fixtures and translation catalogs are `info`; `.invalid`/`.test`/`.example`/`.localhost` are ignored | info/low |
| `first-party-endpoint` | hosts belonging to the repo itself, inferred from `CNAME`, `package.json`, `pyproject.toml`, `setup.cfg`, `Cargo.toml`, `pubspec.yaml` or `composer.json`; classified as first-party and not counted against third-party checks | info |
| `macos-entitlement` | macOS `*.entitlements` capabilities granted without a per-use prompt: location, camera, microphone, photo library, contacts, calendars, Bluetooth, USB, user-selected/Downloads/Desktop/Documents/all files (read-only variants included), Apple Events automation; plain network client/server access is `info` | high/medium/low |
| `browser-capability` | web APIs that touch user data: clipboard read, geolocation, camera/microphone (`getUserMedia`, `enumerateDevices`), screen capture (`getDisplayMedia`, `MediaRecorder`), notifications, history (`history.length`/`pushState`/`replaceState`), USB/serial/Bluetooth, cross-site storage access, file pickers, payment request/Apple Pay, service workers, share sheet | medium/low |
| `client-id` | named persistent identifiers (`client_id`, `device_id`, `visitor_id`, `anonymous_id`, `distinct_id`, `installation_id`) stored in cookies/localStorage or generated as UUIDs | low |
| `fingerprint` | device fingerprinting: dedicated libraries (`fingerprintjs`, `botd`), canvas/WebGL/audio/font probing, WebRTC (peer sees your public IP), screen geometry, UA/cores/memory/plugins, implicit timezone/locale (`toLocaleString()` without explicit locale), battery/network state | high/medium/low |
| `import-time-network` | network calls at module scope (Python module body, JS top level) that run before you call anything | medium/low |
| `import-time-storage` | cookie/`localStorage` writes at JS module top level: they run on load, before user interaction or consent | low |
| `ip-logging` | request IP (`req.ip`, `remote_addr`, `X-Forwarded-For`, `HTTP_X_FORWARDED_FOR`, `True-Client-IP`, `X-Client-IP`, `CF-Pseudo-IPv4`, `Fastly-Client-IP`, …) written to logs or storage; `info` when the same line/window masks, truncates or hashes it | low/info |
| `pii-log` | log/print statements naming personal data, and logged arguments whose name is used as a value/field/method (`console.log(user.id)`, `console.dir(account)`, `{user}`, `request.body`, …; a plain prose word such as "this session." is ignored); `info` when the same line masks/redacts/hashes the value | low/info |
| `pii-email`, `pii-phone`, `pii-address`, `pii-postcode`, `pii-ssn`, `pii-card` | hardcoded email addresses, E.164 and keyword-adjacent local phone numbers (US `(415) 555-0132`, UK `020 7946 0958`, AU `0412 345 678`, …), `tel:`/`sms:`/`mailto:` links, postal addresses (US/DE/FR/ES/PO-box forms; street names must be capitalized so prose like "2 gives … a fresh place" or "via the 1104" is ignored), ZIP/postal codes next to a postal keyword, US SSNs and payment card numbers (Luhn + issued IIN prefix; Amex 15, Diners 14, 13/16/19 otherwise) in source/config; example/test values, decimal fractions and dependency version strings (`packageManager: yarn@4.18.1`) ignored, role mailboxes, package-metadata emails (`package.json`, `*.gemspec`, …) and `tel:`/`sms:`/`mailto:` links are `info`; emails/addresses published in docs (including `docs/*.txt`), contributor files (`AUTHORS`), licences, translation catalogs (`.po`) and test paths are one aggregated `info` per file; URL userinfo (`user:pass@host`), scp-style `git@host:repo`, GitHub noreply addresses, fediverse handles (`@user@instance`), Ruby ranges (`..@instance_var`), Xcode asset names (`Icon@2x.png`) and `user@10.0.0.2` SSH logins are not treated as emails | low/info |
| `tracking-cookie` | known tracking cookie names (including `__Host-`/`__Secure-` prefixed) (`_ga`, GA4 `_ga_<container>`, `_gac_*`, legacy `__utm*`, `_gid`, `_gcl_au`, `_fbp`, `_hj*`, `ajs_*`, `__hstc`, `__hssc`/`__hssrc`, `intercom-*`, `mp_*`, `ph_*`, `_clck`, `_uetvid`, `_ttp`, `_scid` (underscore-prefixed names such as `ph_`/`mp_`/`ajs_` require `=` to avoid DOM attributes like `PH_Actions`), `_epik`, `personalization_id`, `guest_id`, `fr`, `__gads`, `__gpi`, `IDE`, `NID`, …) mapped to their vendor | low |
| `ios-tracking`, `ios-tracking-domain`, `ios-data-type` | Apple privacy manifest (`PrivacyInfo.xcprivacy`): `NSPrivacyTracking`, declared tracking domains, and every `NSPrivacyCollectedDataType` with linked/tracking flags and declared purposes (analytics, advertising, app functionality, …) | low/info |
| `ios-api-category` | Apple required-reason API categories declared in `PrivacyInfo.xcprivacy` (UserDefaults, FileTimestamp, SystemBootTime, DiskSpace, ActiveKeyboards, …) with their reason codes (`CA92.1`, …) | info |
| `ios-purpose-string` | Apple purpose strings in `Info.plist` (`NSCameraUsageDescription`, `NSLocationWhenInUseUsageDescription`, …): the user-facing reason shown when the capability is requested | info |
| `dnt-respect` | repo has trackers and references (or never references) Do-Not-Track, Global Privacy Control / `Sec-GPC` or `DO_NOT_TRACK`; info when an opt-out is handled in code (including SDK switches such as `opt_out_capturing`/`setOptOut`), low when it is only documented or absent | info/low |
| `session-replay-mask` | repo uses a session-replay vendor: info when an input/text masking option is referenced (`maskAllInputs`, `maskTextSelector`, `data-hj-suppress`, `data-clarity-mask`, …), low when none is found and vendor defaults decide what PII is captured | info/low |
| `consent-gating` | analytics/ads/session replay present but no consent manager (OneTrust, Cookiebot, Osano, CookieYes, Klaro, …) detected | low |
| `consent-order` | in an HTML/JS file a tracker initialises (`gtag(`, `fbq(`, `posthog.init`, `_paq`, …) before the consent manager loads | low |
| `consent-mode` | Google Consent Mode signals (`analytics_storage`, `ad_storage`, `ad_user_data`, …); `low` when Google Analytics runs with a CMP but no Consent Mode (EEA requirement) | info/low |
| `consent-state` | consent state stored client-side (`OptanonConsent`, `CookieConsent`, `cc_cookie`, `euconsent-v2`, `didomi_token`, `usprivacy`, `__cmpconsent`, `_iub_cs-*`, …), annotated with the vendor where known (OneTrust, CookieYes, IAB TCF, IAB US Privacy, Didomi, Borlabs, Iubenda) | info |
| `vendor-pii` | SDK configs that attach personal data to telemetry (Sentry `sendDefaultPii: true`, PostHog `person_profiles: "always"`, `anonymize_ip: false`, `store_ip: true`, `track_ip: true`) or that minimise it (`sendDefaultPii: false`, `anonymize_ip: true`, `identified_only`, …: positive `info`) | low/info |
| `tracking-params` | URLs carrying `utm_*`, `fbclid`, `gclid`, `msclkid`, `ttclid`, `yclid`, `li_fat_id`, `s_kwcid`, `epik`, `gad_source`, `gad_campaignid`, `mc_eid`, `_gl`, `gclsrc`, … campaign/linker parameters; `low` in code/config, `info` for links in docs | low/info |
| `pii-in-url` | URLs with personal data in the query (`?email=`/`?email_address=`, `?phone=`/`?phone_number=`, `?name=`, `?user_id=`, `?account_id=`, `?address=`, …): leaks via Referer, access logs, proxies and browser history; `low` in code, `info` for docs links | low/info |
| `data-retention` | retention/expiry windows in config/code (`retention_days`, `ttl`, `expires`, `delete_after`, …); `low` when the repo collects data but no retention setting exists | info/low |
| `upload-surface`, `upload-limit` | endpoints accepting files/request bodies (incl. Java `MultipartFile`), and size caps (`max_file_size`, `MAX_CONTENT_LENGTH`, `client_max_body_size`, `LimitRequestBody`, `limits:`/`limit:`, …); `low` when uploads have no cap | info/low |
| `store-disclosure` | browser-extension data-collection declarations (Firefox `data_collection_permissions`); info when disclosures only exist on the store | info |
| `referrer-policy` | `Referrer-Policy` header, `<meta name="referrer">`, `referrerpolicy=` attributes, `fetch(..., {referrerPolicy})` or `rel="noreferrer"`; `low` when third-party requests exist without one or with `unsafe-url` (the full URL leaks in `Referer`) | info/low |
| `permissions-policy` | `Permissions-Policy` header; `low` when camera/microphone/geolocation/screen/clipboard APIs are used without one | info/low |
| `privacy-doc` | `info` when a privacy policy/manifest exists anywhere in the repo (`PRIVACY.md`, `docs/privacy-policy.md`, `PrivacyInfo.xcprivacy`, …) or the README links an external policy; `low` when data leaves the repo but no policy is shipped or linked | info/low |
| `undisclosed-vendor` | detected telemetry vendors that are not named in any README/privacy doc, when the repo ships one | info |
| `submodule-unpinned` | `.gitmodules` entry tracking a branch/tag ref (`branch = …` that is not a 40-character commit SHA): the recorded commit is ignored by `--remote` updates and the content drifts | low |
| `submodule-host` | `.gitmodules` entry whose host differs from the repository's origin host (read from `.git/config`): the submodule is pulled from another host, a pivot you did not review here | medium |
| `submodule-uninspected` | one `info` finding listing the `.gitmodules` entries: fetch runs with `--no-recurse-submodules`, so only `.gitmodules` was inspected, not the submodule code | info |
| `dockerfile-base-unpinned` | `FROM` without a version tag or `@sha256:` digest, or with the floating `latest` tag (`scratch`, `${ARG}` images and multi-stage aliases are skipped): the base image can change under you | low |
| `custom-check` | findings from `custom_checks` in `.repobeagle.yml` (paths + regex + severity + meaning; capped at 20 matches per check) | configured |
| `commit-unsigned`, `tag-unsigned` | default-branch HEAD / latest tag points at a commit without a verified GitHub signature (unsigned is the norm; `info`) | info |
| `commit-unassociated` | the default-branch commit author email is not linked to a GitHub account | low |
| `release-immutable`, `release-mutable` | the latest GitHub release is (or is not) immutable: a mutable release tag/assets can be replaced | info/low |
| `fork-drift`, `fork-synced` | the repo is a fork: "N commits ahead, M files changed vs upstream" (`low`), or no commits ahead (`info`) | low/info |
| `dependency-confusion` | `pip --extra-index-url` (requirements files, pip config), plaintext npm registry (`.npmrc registry=http://`) or `http://` dependency tarballs, and yarn `resolutions`/npm `overrides`: a dependency can resolve from a lookalike index or have its version forced | medium/low |

Findings from the `privacy`/`telemetry` checks have their snippets **and titles redacted by default** (emails `s***@domain`, cards `4111 **** **** 1111`, phones `+46 ***** 567` and `(415****132`, SSNs `***-**-6789`) so a published badge report does not republish the PII it found. The report prints a redaction notice when it applies, `verify` prints `snippets: redacted by scanner` (or `raw`), `--no-redact` shows raw values and `meta.pii_redacted` records the mode.

Component sources (`.jsx`, `.tsx`, `.vue`, `.svelte`, `.astro`) are scanned like JavaScript for endpoints, scripts, media and imports; HTML pages count as runtime (only markdown/text docs, tests and translations are demoted). Tags split across lines (`<img\n src=…`, `<link\n rel=stylesheet href=…`) are attributed to the nearest opening tag, and `<link>` rel/href are parsed in any attribute order. Test fixtures and fake hosts (`example.com`, single-label names, private ranges) are excluded or downgraded so the checks don't drown a verdict in noise; files over 2 MB are skipped for telemetry/privacy (generated/minified). `target/` build output is skipped like `dist/` and `build/`.

`repobeagle verify` prints the same counts line (`privacy: trackers N, pii N, …`) and the declared scope (`full`/`only`/`excluded`), warning if the findings contradict `meta.privacy_mode`, the stored `privacy_summary`, the stored verdict/counts, or `meta.ruleset` differs from the scanner, from the signed report, so a badge consumer sees the privacy profile without downloading the JSON. `badge.json` also carries a `privacy` object with those counts (extra keys are ignored by shields.io and available to any API consumer). The report prints a one-line `Privacy profile` (tracker vendors, third-party hosts, PII items, permission scopes, consent signals, identity-sharing calls) before the detailed summary. Report and `--json` output add a one-line `meta.privacy_profile` and a structured `privacy_summary` grouping what was found by kind (trackers by telemetry kind and vendor, PII incl. IP logging, permissions incl. browser capabilities, fingerprinting, storage/cookies incl. import-time writes, consent, vendor configs, first-party vs third-party network signals incl. import-time requests and tracking params, replay masking, identity, retention, uploads, transparency) so you can see *what kinds* a repo has without reading every finding. Suppressed findings are excluded from it and counted separately.

### Suppressing reviewed findings

If you reviewed a finding and accept it, add a `.repobeagleignore` at the repo root. One entry per line, `rule [# reason] [@YYYY-MM-DD]`; bare rule ids and globs stay valid:

```
# comments are ignored
Download-and-execute  # installer is pinned by tag
telemetry-devtool  # analytics loads only after consent @2026-12-31
pii-*  # reviewed by the privacy team, revisit at the next audit
```

Add or update entries with `repobeagle ignore <rule> --reason "…" --until YYYY-MM-DD [--file FILE]` (an existing entry for the same rule is updated in place, not duplicated); `repobeagle ignore --list` shows each entry with its status, and `--report r.json` refuses a rule that matches no finding so a typo cannot silently suppress nothing.

Matching findings stay in `--json` with `"suppressed": true` plus `"suppression": {rule, reason, until, line, status}`, `meta.suppressed` counts them (kept as a number for compatibility) and `meta.suppressions` lists every parsed entry as `{rule, reason, until, status, line}`. Suppressed findings are removed from the verdict and the printed report, and the AI review does not see them.

Lifecycle: an entry with `@date` stops suppressing after that date. The finding comes back active, the report notes `suppression for <rule> expired on <date>; finding re-activated`, `meta.suppressions[].status` becomes `expired`, and an expired match carries `suppression_expired` on the finding. A malformed date keeps the entry active and is warned about, so a typo never silently unsuppresses. Expiry depends on the clock: `BEAGLE_TODAY=YYYY-MM-DD` pins it (tests, airgapped runs, reproducible reports). Suppression is opt-in per repo and never changes what is scanned.

#### Signed policy waivers (`.repobeagle-policy.json`)

`.repobeagleignore` proves *someone with commit access* accepted a finding; it does not prove *who*. For shared and org repositories, `.repobeagle-policy.json` records waivers with a rationale and an optional expiry, and can be signed by a reviewer with cosign (keyless under a workflow identity, or a key). The schema is strict (unknown keys, a missing rationale, duplicate rules or a malformed date fail the scan instead of silently waiving nothing):

```json
{
  "version": 1,
  "waivers": [
    {"rule": "Download-and-execute", "reason": "installer is pinned by tag", "until": "2027-01-31"},
    {"rule": "npm lifecycle script*", "reason": "node setup reviewed in PR 482"}
  ]
}
```

```bash
repobeagle policy                          # list waivers, status, digest and signature state
repobeagle policy --sign                   # keyless cosign sign-blob under GitHub OIDC
repobeagle policy --sign --key cosign.key  # local key; writes .repobeagle-policy.sigstore.json
repobeagle policy --verify --key cosign.pub
```

The policy applies exactly like `.repobeagleignore` (active entries suppress; an expired entry re-activates its finding with a warning). Suppressed findings keep `"suppression": {rule, reason, until, status, source: "policy", attestation, signer}`; unsigned policies are labelled `unattested`, and a present bundle records the certificate identity (or key hint) in `meta.waivers.signers`. `meta.waivers` carries the policy and bundle SHA-256 digests, and the badge endpoint gets `waivers: {attested, count, suppressed}` so a reader can see that accepted findings exist.

`verify` re-fetches the policy at the report's pinned commit (or reads `--policy`/`--policy-bundle`), checks both digests, and verifies the signature with `--waiver-identity-regexp` (default: the same official scan/service/index workflow) or `--waiver-key`. A signature from an identity outside the allowlist, a changed policy or a missing bundle for a report that declared one is rejected; an unsigned policy remains valid but prints `unattested`. The report's own signature only proves the scanner produced the report, so this second check is what binds an acceptance to the reviewer.

```bash
repobeagle verify --report report.json --bundle report.sigstore.json \
  --policy .repobeagle-policy.json --policy-bundle .repobeagle-policy.sigstore.json \
  --waiver-identity-regexp '^https://github\.com/ORG/REPO/\.github/workflows/review\.yml@refs/heads/main$'
```

</details>
