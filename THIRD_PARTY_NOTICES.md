# Third-party data and assets

Network Inspector bundles the following. Versions are the ones fetched on
2026-11-30; `tools/build_geodb.py` documents how to refresh the data.

| What | Where it is | Source | License |
|---|---|---|---|
| IP to country ranges | `src/network_inspector/data/country.bin.gz` | [ip-location-db](https://github.com/sapics/ip-location-db) `geo-whois-asn-country` 2.3.2026061719 | CC0-1.0 |
| IP to network owner (ASN) ranges | `src/network_inspector/data/asn.bin.gz` | ip-location-db `asn` 2.3.2026061719, built from RouteViews and DB-IP ASN Lite | CC BY 4.0 |
| Country names | `src/network_inspector/data/countries.json` | [flag-icons](https://github.com/lipis/flag-icons) 7.6.0 `country.json` | MIT |
| Country flags (SVG) | `src/network_inspector/web/flags/` | flag-icons 7.6.0, `flags/4x3` | MIT |
| IBM Plex Sans, IBM Plex Mono (fonts) | `src/network_inspector/web/fonts/ibm-plex-*.woff2` | [IBM Plex](https://github.com/IBM/plex), Latin and Latin Extended subsets | SIL Open Font License 1.1 (`fonts/OFL-IBM-Plex.txt`) |
| Space Grotesk (font) | `src/network_inspector/web/fonts/space-grotesk-*.woff2` | [Space Grotesk](https://github.com/floriankarsten/space-grotesk), Latin and Latin Extended subsets | SIL Open Font License 1.1 (`fonts/OFL-Space-Grotesk.txt`) |

Attribution required by the ASN data:

- IP to ASN data by DB-IP: <a href="https://db-ip.com">IP Geolocation by DB-IP</a>
- IP to AS number data by Route Views (routeviews.org)

Both databases were converted to a compact binary range table; no ranges were
edited, but neighbouring ranges with the same value were merged and IPv6
ranges are stored by their 64-bit routing prefix.

The project's own code is under the MIT license (see `LICENSE`).

Runtime dependency (not bundled): [psutil](https://github.com/giampaolo/psutil), BSD-3-Clause.
