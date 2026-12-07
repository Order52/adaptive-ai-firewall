# Vendored front-end code

Served from `/static/vendor/` by the controller itself. Nothing is fetched from a CDN at runtime (ADR-015); CSP stays `script-src 'self'`.

| Library | Version | Licence | Source | Used for |
|---|---|---|---|---|
| uPlot | 1.6.32 (2025-03-14) | MIT (`uplot/LICENSE`) | npm `uplot@1.6.32`, tarball sha1 `c800a63b432bad692d6d746f44f0882aa73a49ae` (matches the registry) | risk-history chart in the case file |

| File | sha256 |
|---|---|
| `uplot/uPlot.iife.min.js` | `19c8d4c6ad88929a79f4ae49d6f7161566dfd0ba3d15cc495e974f787eb78f1f` |
| `uplot/uPlot.min.css` | `df630c6a8d6f8eeaff264b50f73ce5b114f646ffd9a0bb74f049b0a00135fa04` |
| `uplot/LICENSE` | `8f989229699b4fe2f1a0432d0e9edc338a8a911e250e2d1b01ecd770a5f5b1bd` |

To update: download the new tarball, check it against the registry shasum, copy `dist/uPlot.iife.min.js`, `dist/uPlot.min.css` and `LICENSE`, update this table, and re-run `tests/unit/test_dashboard_static.py` (it verifies these hashes).
