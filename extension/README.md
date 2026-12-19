# RepoBeagle browser extension

A minimal Manifest V3 popup that opens a **local** RepoBeagle report. It is
explicitly gated:

- **No content scripts, no background worker, no page access.** The extension
  cannot read or modify tabs, pages, cookies or browsing history.
- **No network requests from the extension.** It only validates and opens a
  user-entered loopback URL (`http://127.0.0.1:...`, `localhost` or `[::1]`)
  with `chrome.tabs.create`.
- **Explicit user action only.** Nothing runs automatically; opening the popup
  and pressing the button is required.
- **Minimal permission:** `storage` to remember the last loopback URL. There
  are no host permissions.
- **Unsupported integrations stay gated.** Hosted/remote report URLs, automatic
  page scanning, in-page badges and content-script injection are not enabled.

## Load locally

1. Open `chrome://extensions` (or the equivalent Chromium/Edge page).
2. Enable **Developer mode**.
3. Choose **Load unpacked** and select this `extension/` directory.
4. Start a local report surface (for example `repobeagle serve` or the hosted
   page) and open its loopback URL from the popup.

The popup's URL validation is tested without a browser; real browser loading is
a manual step and is not part of CI.
