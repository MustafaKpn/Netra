#!/usr/bin/env python3
"""Build the bundled company logos shown beside network owners.

Output (both shipped with the app, nothing is fetched while it runs):
    src/netra/web/logos.svg    one <symbol id="lg-SLUG"> per logo, one colour
    src/netra/web/logos.json   {"asn": {"15169": "google", ...}, ...}

Usage:
    python3 tools/build_logos.py            # downloads into a cache folder
    python3 tools/build_logos.py --cache DIR

Inputs:
  * theSVG (github.com/glincker/thesvg), pinned to THESVG_COMMIT. It gathers
    Simple Icons and other collections and records a licence and a website
    for every logo. Only logos it labels with a licence in OPEN_LICENSES and
    that have a one-colour ("mono") drawing are used.
  * PeeringDB's public list of networks, read only for "network number ->
    website", to match a network to a logo by website. None of it is shipped.
  * src/netra/data/asn.bin.gz, the owner names the app already shows.

A wrong logo is worse than no logo, so matching is strict. A network gets a
logo when one of these holds:
  1. its PeeringDB website is the logo's own website and its owner name
     contains the logo's name;
  2. its owner name, minus the legal form ("Inc.", "GmbH"), is the logo's
     name -- unless that name is an ordinary word ("Delta", "Boost"), which
     needs an entry in PLAIN_WORD_BRANDS;
  3. a hand-written rule in RULES.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

THESVG_COMMIT = "888443e6a9da718e0e13b3b11b3e667462d8cda0"
THESVG_RAW = f"https://raw.githubusercontent.com/glincker/thesvg/{THESVG_COMMIT}"
PEERINGDB_NETS = "https://www.peeringdb.com/api/net?fields=asn,website&limit=0"
OPEN_LICENSES = {"CC0-1.0", "MIT", "Apache-2.0"}
MAX_SVG_BYTES = 12_000
AGENT = "logo-build-script"

# Brand names that are also ordinary words, checked by hand.
PLAIN_WORD_BRANDS = {
    "allegro", "apple", "blackberry", "bombardier", "caterpillar", "chase",
    "dell", "google", "gusto", "intel", "intuit", "line", "orange", "proton",
    "seat", "square", "stripe", "target", "valve", "yelp",
}

# Logos never used, whatever the matcher finds: the brand owner restricts
# reuse and the open-licence label on the file is doubtful.
NEVER = {"aws", "alibaba", "tencent"}

# Matches thrown out after reading the whole list by hand: the network is a
# different organisation that happens to share the name (Apache Corporation
# is an oil company, not the software foundation).
WRONG = {
    "apache", "argo", "auchan", "bedrock-aws", "braintrust", "cnet", "docker",
    "erlang", "foxtel", "freenet", "gemini-google", "goose-codename", "houdini",
    "linux", "loopback", "mage-ai", "menlo-lucy-jan-nano", "mistral", "nano",
    "netbox", "nucleo", "openstack", "pandora", "plex", "saturn", "shadow",
    "sunrise", "teamcity", "thunderbird", "veritas", "webstorm", "zelle",
}

# Owner-name pattern -> logo. For large owners whose registered name is not
# the brand name. Matched against the lower-case owner name.
RULES = [
    (r"^verizon\b", "verizon"),
    (r"^ford motor\b", "ford"),
    (r"\balibaba\b", "alibaba-cloud"),
    (r"^lg (powercomm|dacom|uplus)\b", "lg"),
    (r"^sony\b", "sony"),
    (r"^vodafone\b", "vodafone"),
    (r"^orange (espagne|polska|romania|belgium|slovensko|moldova|business)\b", "orange"),
    (r"^telenor\b", "telenor"),
    (r"^british telecommunications\b", "bt"),
    (r"^charter communications\b", "spectrum"),
    (r"^(centurylink|level 3) communications\b", "lumen"),
    (r"^reliance jio\b", "jio"),
    (r"^bharti airtel\b", "airtel"),
    (r"^netflix\b", "netflix"),
    (r"^facebook\b", "meta"),
    (r"^hetzner\b", "hetzner"),
    (r"^ovh\b", "ovh"),
    (r"^akamai\b", "akamai"),
    (r"^linode\b", "akamai"),
    (r"^zoom video communications\b", "zoom"),
    (r"^huawei\b", "huawei"),
    (r"^samsung\b", "samsung"),
    (r"^cisco\b", "cisco"),
    (r"^twitter\b", "x"),
    (r"^yandex\b", "yandex"),
    (r"^cloudflare\b", "cloudflare"),
    (r"^fastly\b", "fastly"),
    (r"^digitalocean\b", "digitalocean"),
    (r"^the constant company\b", "vultr"),
    (r"^scaleway\b", "scaleway"),
    (r"^contabo\b", "contabo"),
    (r"^ionos\b", "ionos"),
    (r"^sky uk\b", "sky"),
    (r"^virgin media\b", "virgin-media"),
    (r"^deutsche telekom\b", "deutsche-telekom"),
    (r"^t-mobile\b", "deutsche-telekom"),
    (r"^space exploration technologies\b", "spacex"),
    (r"^github\b", "github"),
    (r"^gitlab\b", "gitlab"),
    (r"^wikimedia\b", "wikipedia"),
    (r"^mozilla\b", "mozilla"),
    (r"^valve corp", "valve"),
    (r"^telegram\b", "telegram"),
    (r"^bytedance\b", "bytedance"),
    (r"^dropbox\b", "dropbox"),
    (r"^spotify\b", "spotify"),
]

LEGAL_FORMS = (
    r"\b(inc|incorporated|llc|l\.l\.c|ltd|limited|corp|corporation|co|company"
    r"|gmbh|ag|sa|s\.a|sas|bv|b\.v|plc|pty|srl|spa|s\.p\.a|ab|as|a/s|oy|oyj|nv"
    r"|kg|se|lp|sl|s\.l|sarl|kk|k\.k|pte|pvt|private|jsc|pjsc|ooo|llp|lda"
    r"|ltda|sp|z o\.o|a\.s|s\.r\.o|d\.o\.o|bhd|sdn|tbk|pt)\b"
)
TWO_PART_SUFFIXES = {
    "co.uk", "com.au", "com.br", "co.jp", "com.tr", "co.za", "com.mx", "co.in",
    "com.ar", "co.nz", "com.cn", "net.au", "org.uk", "ne.jp", "co.kr", "com.sg",
    "com.hk", "net.br", "com.co", "com.ua", "co.id", "com.my", "com.pl",
    "com.tw", "or.jp", "ac.uk", "net.id", "com.ph", "com.pk", "com.bd",
    "net.tr", "com.vn", "com.ng", "co.th",
}
# Never a single company's own website.
SHARED_SITES = {
    "github.com", "github.io", "google.com", "microsoft.com", "amazon.com",
    "apple.com", "wikipedia.org", "facebook.com", "twitter.com", "x.com",
    "linkedin.com", "apache.org", "youtube.com", "medium.com", "gitlab.com",
    "sourceforge.net", "readthedocs.io", "vercel.app", "netlify.app",
    "herokuapp.com", "web.app", "pages.dev", "notion.so",
}
REGISTRY_LABELS = {"gov", "edu", "com", "net", "org", "ac", "co", "gob", "go", "mil", "nic"}

SVG_NS = "{http://www.w3.org/2000/svg}"
SHAPES = {"g", "path", "circle", "rect", "ellipse", "polygon", "polyline", "line"}
SHAPE_ATTRS = {
    "d", "points", "cx", "cy", "r", "rx", "ry", "x", "y", "x1", "y1", "x2", "y2",
    "width", "height", "transform", "fill-rule", "clip-rule",
}


def site(url: str) -> str:
    """The registered domain of a URL: "https://www.bbc.co.uk/x" -> "bbc.co.uk"."""
    if not url:
        return ""
    if "//" not in url:
        url = "http://" + url
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""
    parts = host.split(".")
    if len(parts) < 2:
        return ""
    if ".".join(parts[-2:]) in TWO_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def plain(name: str) -> str:
    """An owner or brand name without legal form, spaces or punctuation."""
    text = re.sub(r"\(.*?\)", "", name.lower()).replace(",", " ")
    for _ in range(4):
        text = re.sub(LEGAL_FORMS + r"[\s.]*$", "", text.strip())
    return re.sub(r"[^a-z0-9]", "", text)


def usable(icons: list[dict]) -> dict[str, dict]:
    return {
        i["slug"]: i for i in icons
        if i.get("collection") == "brands" and i.get("license") in OPEN_LICENSES
        and "mono" in i.get("variants", {}) and i["slug"] not in NEVER | WRONG
        and re.fullmatch(r"[a-z0-9][a-z0-9-]*", i["slug"])
    }


def match(owners: dict[int, str], icons: dict[str, dict], websites: dict[int, str],
          words: set[str]) -> dict[int, str]:
    """Network number -> logo slug, by the three rules in the module docstring."""
    by_site: dict[str, list[str]] = {}
    for slug, i in icons.items():
        domain = site(i.get("url", ""))
        if domain:
            by_site.setdefault(domain, []).append(slug)
    by_name: dict[str, str] = {}
    for slug, i in icons.items():
        key = plain(i["title"])
        if len(key) >= 4:
            by_name.setdefault(key, slug)
    rules = [(re.compile(p), slug) for p, slug in RULES if slug in icons]

    out: dict[int, str] = {}
    for asn, owner in owners.items():
        low = owner.lower()
        slug = next((s for pattern, s in rules if pattern.search(low)), None)
        if slug is None:
            domain = site(websites.get(asn, ""))
            first = domain.split(".")[0].replace("-", "")
            options = by_site.get(domain, [])
            if options and domain not in SHARED_SITES and first not in REGISTRY_LABELS:
                same = [s for s in options if s.replace("-", "") == first]
                pick = (same or options)[0]
                # The website alone is not enough: the names must agree too.
                if (same or len(options) == 1) and plain(icons[pick]["title"]) in plain(owner):
                    slug = pick
        if slug is None:
            slug = by_name.get(plain(owner))
            if slug and slug in words and slug not in PLAIN_WORD_BRANDS:
                slug = None
        if slug:
            out[asn] = slug
    return out


def symbol(slug: str, svg_text: str) -> str | None:
    """One sprite <symbol> from a logo file, or None if the file is not plain shapes."""
    if len(svg_text) > MAX_SVG_BYTES or "<!ENTITY" in svg_text or "<!DOCTYPE" in svg_text:
        return None
    try:
        root = ET.fromstring(svg_text)
    except ET.ParseError:
        return None
    box = root.get("viewBox", "")
    if root.tag != SVG_NS + "svg" or not re.fullmatch(r"[-\d. ]+", box):
        return None

    def copy(node) -> str | None:
        tag = node.tag.removeprefix(SVG_NS)
        if tag in ("title", "desc"):
            return ""
        if tag not in SHAPES:
            return None
        attrs = "".join(
            f' {k}="{v}"' for k, v in node.attrib.items()
            if k in SHAPE_ATTRS and re.fullmatch(r"[-\w.,()\s+]*", v)
        )
        inner = [copy(child) for child in node]
        if None in inner:
            return None
        body = "".join(inner)
        return f"<{tag}{attrs}>{body}</{tag}>" if body else f"<{tag}{attrs}/>"

    parts = [copy(child) for child in root]
    if None in parts or not any(parts):
        return None
    return f'<symbol id="lg-{slug}" viewBox="{box.strip()}">{"".join(parts)}</symbol>'


def fetch(url: str, path: Path) -> bytes:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(url, headers={"User-Agent": AGENT})
        with urllib.request.urlopen(request, timeout=120) as response:
            path.write_bytes(response.read())
    return path.read_bytes()


def main() -> int:
    from netra.geo import RangeDB

    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--cache", type=Path, default=ROOT / "build" / "logo-cache")
    parser.add_argument("--words", type=Path, default=Path("/usr/share/dict/words"))
    args = parser.parse_args()

    icons = usable(json.loads(fetch(f"{THESVG_RAW}/src/data/icons.json",
                                    args.cache / "icons.json")))
    nets = json.loads(fetch(PEERINGDB_NETS, args.cache / "peeringdb-net.json"))["data"]
    websites = {n["asn"]: n.get("website") or "" for n in nets}
    words = {w.strip() for w in args.words.read_text("utf-8").splitlines() if w.strip().islower()}
    if len(words) < 10_000:
        print("word list missing or too small; refusing to guess", file=sys.stderr)
        return 1

    owners = {}
    for label in RangeDB(ROOT / "src/netra/data/asn.bin.gz").labels:
        number, _, owner = label.partition("|")
        if number.isdigit() and owner:
            owners[int(number)] = owner
    matched = match(owners, icons, websites, words)

    symbols, dropped = {}, []
    for slug in sorted(set(matched.values())):
        raw = fetch(f"{THESVG_RAW}/public{icons[slug]['variants']['mono']}",
                    args.cache / "svg" / f"{slug}.svg")
        made = symbol(slug, raw.decode("utf-8", "replace"))
        if made:
            symbols[slug] = made
        else:
            dropped.append(slug)
    asn = {str(a): s for a, s in sorted(matched.items()) if s in symbols}

    web = ROOT / "src/netra/web"
    (web / "logos.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg">' + "".join(symbols.values()) + "</svg>\n",
        "utf-8")
    licenses = {s: icons[s]["license"] for s in symbols}
    (web / "logos.json").write_text(json.dumps(
        {"source": f"thesvg@{THESVG_COMMIT[:12]}", "licenses": licenses, "asn": asn},
        separators=(",", ":"), sort_keys=True) + "\n", "utf-8")
    print(f"{len(symbols)} logos for {len(asn)} of {len(owners)} networks; "
          f"{len(dropped)} logo files skipped as not plain shapes: {', '.join(dropped) or '-'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
