# Third-Party Notices for Nyx Browser

Nyx Browser uses and distributes the following third-party open-source and proprietary components. Full license texts for redistributed assets are included in the `licenses/` directory alongside `Nyx.exe`.

## Core & Runtime Components

### adblock (`adblock-rust`)
- **License:** Mozilla Public License 2.0 (`MPL-2.0`)
- **Copyright:** Brave Software, Inc. and contributors
- **Source:** https://github.com/brave/adblock-rust
- **Notes:** Linked as a Rust crate (`adblock` 0.13.6) for network and cosmetic content filtering in Nyx Shield. Full MPL-2.0 text: `licenses/LICENSE.MPL-2.0`.

### Brave adblock-resources (`resources.json`)
- **License:** GNU General Public License v3.0 or later (`GPL-3.0`), `MPL-2.0`, `MIT` (`video-bg-play`), `BSD-3-Clause` (`brave-disable-pageview-api`)
- **Copyright:** Brave Software, Inc., Raymond Hill (uBlock Origin), Mozilla Corporation, and respective upstream contributors
- **Source:** https://github.com/brave/adblock-resources, https://github.com/brave/uBlock, https://github.com/gorhill/uBlock
- **Notes:** Distributed as a **separate external data file** (`resources.json` next to `Nyx.exe`, not compiled into `Nyx.exe`), verified at runtime against its pinned SHA-256 digest. If absent or modified, Nyx Shield safely disables scriptlets and redirects without failing. Full provenance and license texts: `licenses/BRAVE-RESOURCES.md`, `licenses/LICENSE.GPL-3.0`, `licenses/LICENSE.MPL-2.0`, `licenses/LICENSE.MIT-video-bg-play`, `licenses/LICENSE.BSD-3-Clause`.

### ring
- **License:** ISC / OpenSSL / BoringSSL-compatible permissive license
- **Copyright:** Brian Smith and contributors
- **Source:** https://github.com/briansmith/ring
- **Notes:** Cryptographic primitives used for local pairing / transport features (`ring` 0.17.14).

### tao & wry (`nyx-wry-composition`)
- **License:** `Apache-2.0 OR MIT`
- **Copyright:** Tauri Programme within The Commons Conservancy and contributors
- **Source:** https://github.com/tauri-apps/tao, https://github.com/tauri-apps/wry
- **Notes:** Windowing (`tao` 0.38.0) and WebView2 composition bindings (`nyx-wry-composition` 0.58.2). MIT notice: `licenses/LICENSE.MIT-wry`.

### ureq
- **License:** `MIT OR Apache-2.0`
- **Copyright:** Martin Algesten and contributors
- **Source:** https://github.com/algesten/ureq
- **Notes:** HTTP client (`ureq` 3.6.0) used for filter list updates and network requests.

### Microsoft Edge WebView2 (`WebView2Loader.dll`)
- **License:** Microsoft WebView2 SDK License
- **Copyright:** Microsoft Corporation
- **Source:** https://developer.microsoft.com/microsoft-edge/webview2/
- **Notes:** Redistributable native loader DLL shipped alongside `Nyx.exe`.

### Inter v4 Variable Font
- **License:** SIL Open Font License 1.1 (`OFL-1.1`)
- **Copyright:** Rasmus Andersson and The Inter Project Authors
- **Source:** https://rsms.me/inter/
- **Notes:** Embedded locally for Nyx UI typography (zero external font requests). Full text: `licenses/LICENSE.OFL-1.1-Inter.txt`.

### Mozilla PDF.js
- **License:** Apache License 2.0 (`Apache-2.0`) and bundled font/cmap notices
- **Copyright:** Mozilla Foundation and contributors
- **Source:** https://github.com/mozilla/pdf.js
- **Notes:** Offline PDF viewer assets. Full notices and provenance: `licenses/pdf/THIRD-PARTY-NOTICES.txt` and `licenses/pdf/SOURCES.json`.

## Nyx Shield Filter Lists (Downloaded Separately)

Nyx Shield downloads and updates third-party filter lists at runtime; these lists are not compiled into `Nyx.exe`:

- **EasyList, EasyPrivacy, EasyList Cookie / Annoyances** - Dual-licensed under `GPL-3.0` and `CC BY-SA 3.0` (EasyList authors, https://easylist.to/).
- **Peter Lowe's Ad and tracking server list** - Provided by Peter Lowe under the author's terms of use (https://pgl.yoyo.org/adservers/).
- **HaGeZi Multi PRO DNS Blocklist** - `GPL-3.0` (Gerd Zimmermann / HaGeZi, https://github.com/hagezi/dns-blocklists).
