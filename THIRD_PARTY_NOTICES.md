# Third-party data and assets

Netra bundles the following. Versions are the ones fetched on
2026-11-30; `tools/build_geodb.py` documents how to refresh the data.

| What | Where it is | Source | License |
|---|---|---|---|
| IP to country ranges | `src/netra/data/country.bin.gz` | [ip-location-db](https://github.com/sapics/ip-location-db) `geo-whois-asn-country` 2.3.2026061719 | CC0-1.0 |
| IP to network owner (ASN) ranges | `src/netra/data/asn.bin.gz` | ip-location-db `asn` 2.3.2026061719, built from RouteViews and DB-IP ASN Lite | CC BY 4.0 |
| Country names | `src/netra/data/countries.json` | [flag-icons](https://github.com/lipis/flag-icons) 7.6.0 `country.json` | MIT |
| Country flags (SVG) | `src/netra/web/flags/` | flag-icons 7.6.0, `flags/4x3` | MIT |
| Company logos (one-colour SVG), 316 logos | `src/netra/web/logos.svg`, list in `src/netra/web/logos.json` | [theSVG](https://github.com/glincker/thesvg) at commit `888443e6a9da`, fetched 2026-12-06; it gathers [Simple Icons](https://github.com/simple-icons/simple-icons) and other collections | Per logo, as theSVG records it: CC0-1.0 (most), MIT or Apache-2.0. `logos.json` lists the licence of each one |
| IBM Plex Sans, IBM Plex Mono (fonts) | `src/netra/web/fonts/ibm-plex-*.woff2` | [IBM Plex](https://github.com/IBM/plex), Latin and Latin Extended subsets | SIL Open Font License 1.1 (`fonts/OFL-IBM-Plex.txt`) |
| Space Grotesk (font) | `src/netra/web/fonts/space-grotesk-*.woff2` | [Space Grotesk](https://github.com/floriankarsten/space-grotesk), Latin and Latin Extended subsets | SIL Open Font License 1.1 (`fonts/OFL-Space-Grotesk.txt`) |

Attribution required by the ASN data:

- IP to ASN data by DB-IP: <a href="https://db-ip.com">IP Geolocation by DB-IP</a>
- IP to AS number data by Route Views (routeviews.org)

Both databases were converted to a compact binary range table; no ranges were
edited, but neighbouring ranges with the same value were merged and IPv6
ranges are stored by their 64-bit routing prefix.

About the company logos:

- The licences above cover the drawing files. The logos themselves are
  trademarks of their owners. Netra shows one only to say which company owns a
  network, and is not connected to or endorsed by any of them.
- Only logos that theSVG labels CC0-1.0, MIT or Apache-2.0 are bundled. Logos
  it labels "fair use", "trademark" or similar are left out, which is why some
  large owners (Amazon, Microsoft, Oracle) have none.
- `tools/build_logos.py` rebuilds the files and documents how a network is
  matched to a logo. It reads PeeringDB's public network list (network number
  and website) to do the matching; no PeeringDB data is shipped.
- A trademark owner who wants a logo removed can open an issue.

The project's own code is under the MIT license (see `LICENSE`).

Runtime dependency (not bundled): [psutil](https://github.com/giampaolo/psutil), BSD-3-Clause.
