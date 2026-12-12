# Network Analyzer

A Chrome DevTools panel for reverse engineering web APIs: every request a page makes, searchable down to the response body, and one click away from a cURL, `fetch` or Python version of it.

![Network Analyzer: a login request and its JSON response](docs/screenshots/regex-search.png)

Open DevTools, switch to the **Network Analyzer** tab and use the site. Every request shows up as it happens. Click one to see its headers, body and response. Search across all of them at once, with regular expressions, including what the server sent back.

## Why

Chrome's Network tab is built for performance debugging. When you're trying to understand how a site talks to its backend, you want something else: find the request that returned a given value, read its JSON, and replay it outside the browser.

The Network tab can't search response bodies with a regex, buries the request payload, and its "Copy as fetch" output isn't something you'd paste into a script as is. This panel does those things first.

## Features

| | |
| --- | --- |
| **Live capture** | Every request the page makes: XHR and fetch, documents, scripts, stylesheets, images, fonts, media. **Stop Capture** pauses it, **Clear** empties the list. |
| **Search everything** | One box searches URLs, request headers, response headers, request bodies and response bodies. Regular expressions work: `"(accessToken\|refreshToken)"` finds the request that returned a token. |
| **Filters** | Method (GET, POST, PUT, DELETE, PATCH), status (2xx to 5xx), resource type and URL or domain. They combine with the search. |
| **Request details** | URL, parsed query parameters, headers and body (JSON, form data or raw). |
| **Response details** | Status line, headers, and the body, with JSON pretty-printed. |
| **Search in a response** | A search box inside the response body highlights every match. **Tab** jumps to the next one, ⇧Tab to the previous. |
| **Replay it elsewhere** | Each request as a **cURL** command, a **JavaScript `fetch`** call and a **Python `requests`** snippet, each with a copy button. |
| **LLM Details** | The full request and response as plain text, ready to paste into ChatGPT or Claude and ask "what does this API do?". |
| **Errors stand out** | Methods and status codes are color-coded. Failed requests get a red marker. |
| **Dark mode** | One button, remembered between sessions. |

<table>
  <tr>
    <td><img src="docs/screenshots/requests.png" alt="Every request of a page" /></td>
    <td><img src="docs/screenshots/request-detail.png" alt="Request headers and body" /></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/curl.png" alt="Request as JavaScript fetch and Python" /></td>
    <td><img src="docs/screenshots/llm.png" alt="LLM-ready request and response" /></td>
  </tr>
</table>

![Dark mode, searching inside a response body](docs/screenshots/dark.png)

## Install

It isn't on the Chrome Web Store: load it from source.

1. Clone this repository.
2. Open `chrome://extensions` and turn on **Developer mode** (top right).
3. Click **Load unpacked** and pick the repository folder.
4. Open DevTools on any page (⌘⌥I on macOS, Ctrl+Shift+I elsewhere). A **Network Analyzer** tab is there.

## Keyboard shortcuts

| Action | Keys |
| --- | --- |
| Focus the search box | / |
| Clear all filters | Esc |
| Search in the response body | ⌘F / Ctrl+F |
| Next / previous match in the response | Tab / ⇧Tab |

## How it works

Two Chrome APIs, because neither has everything:

1. `background.js` is a service worker listening to `chrome.webRequest`. It sees every request at each stage: body before it's sent (`onBeforeRequest`), headers (`onBeforeSendHeaders`), response headers (`onHeadersReceived`), then completion or error. Each stage is forwarded to the panel.
2. `webRequest` can't read response bodies. The panel gets them from `chrome.devtools.network.onRequestFinished`, then matches each one to its request by URL, method and time.

Everything stays in the panel's memory. Nothing is stored or sent anywhere, apart from the dark mode and panel height preferences.

| File | Role |
| --- | --- |
| `manifest.json` | Manifest V3. Permissions: `webRequest`, `tabs`, `storage`, all URLs |
| `background.js` | Captures requests with `webRequest` and sends them to open panels |
| `devtools.html`, `devtools.js` | Registers the DevTools panel |
| `panel.html`, `panel.js` | The UI: list, filters, search, detail tabs, code generation |
| `REQUIREMENTS.md` | The original spec |

## Limits

- Some response bodies aren't available: binary content, and some cross-origin responses.
- The panel lists requests from every tab, not only the one you're inspecting. Use the URL filter to narrow it down. Response bodies are only available for the inspected tab.
- Requests made before the panel was opened only appear if the service worker still holds them.
- Thousands of requests in one session make the list slower. **Clear** helps.

## Screenshots

The images above are the real panel, captured with headless Chrome while browsing [DummyJSON](https://dummyjson.com), a fake REST API. The account in them is DummyJSON's public demo user.

---

Use it on sites you're allowed to analyze, and respect their terms of service.
