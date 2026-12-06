// The traffic filter language. Pure functions (no page access), unit-tested
// in tests/js/.
//
//   google            any field contains "google"
//   port:443          either port is 443
//   country:US        country code or part of the country name
//   proto:dns         protocol (DNS, HTTPS...) or transport (tcp, udp)
//   ip:192.168.       address contains
//   host: proc: iface: dir: info: label:
//   is:new  is:watched  is:lab
//   lab:3             practice traffic from lesson run number 3
//   -proto:dns        a leading minus excludes
//
// Terms are combined with AND.

/** Accepted key spellings -> canonical key. */
export const KEYS = {
  ip: 'ip', addr: 'ip', address: 'ip',
  host: 'host', name: 'host',
  port: 'port',
  proto: 'proto', protocol: 'proto',
  country: 'country', cc: 'country',
  iface: 'iface', if: 'iface', interface: 'iface',
  proc: 'proc', program: 'proc', app: 'proc',
  dir: 'dir', direction: 'dir',
  info: 'info',
  label: 'label',
  lab: 'lab',
  is: 'is',
};

const DIRECTIONS = {
  out: 'out', sent: 'out', request: 'out', requests: 'out',
  in: 'in', received: 'in', response: 'in', responses: 'in',
  local: 'local',
};

/** "port:443 -proto:dns google" -> [{key, value, negate}, ...] */
export function parseQuery(text) {
  return String(text || '').trim().toLowerCase().split(/\s+/).filter(Boolean).map((word) => {
    let negate = false;
    if (word.length > 1 && word[0] === '-') { negate = true; word = word.slice(1); }
    const colon = word.indexOf(':');
    // Only a known key before the colon counts, so IPv6 addresses still work.
    if (colon > 0 && colon < word.length - 1 && KEYS[word.slice(0, colon)]) {
      return { key: KEYS[word.slice(0, colon)], value: word.slice(colon + 1), negate };
    }
    return { key: '', value: word, negate };
  });
}

const lower = (s) => String(s || '').toLowerCase();

/** Does one term match one row? `countryName` maps "US" -> "United States…". */
export function termMatches(term, row, countryName = (cc) => cc) {
  const v = term.value;
  switch (term.key) {
    case 'ip': return lower(row.src).includes(v) || lower(row.dst).includes(v);
    case 'host': return lower(row.host).includes(v);
    case 'port': return String(row.sp) === v || String(row.dp) === v;
    case 'proto': return lower(row.svc).includes(v) || lower(row.tr) === v;
    case 'country': return lower(row.cc) === v || lower(countryName(row.cc)).includes(v);
    case 'iface': return lower(row.if).startsWith(v);
    case 'proc': return lower(row.proc).includes(v);
    case 'dir': return row.dir === (DIRECTIONS[v] || v);
    case 'info': return lower(row.info).includes(v);
    case 'label': return lower(row.label).includes(v);
    case 'lab': return String(row.lab || '') === v;
    case 'is':
      if (v === 'new') return Boolean(row.new);
      if (v === 'watched') return Boolean(row.watched);
      if (v === 'lab') return Boolean(row.lab);
      if (v === 'labeled' || v === 'labelled') return Boolean(row.label);
      return false;
    default: {
      if (row._text === undefined) {
        row._text = [row.src, row.dst, row.host, row.svc, row.tr, row.proc, row.info,
          row.if, row.sp, row.dp, row.label, countryName(row.cc)].join(' ').toLowerCase();
      }
      return row._text.includes(v);
    }
  }
}

/**
 * Build one test function from the filter box and the dropdowns.
 * @param {{text?: string, iface?: string, service?: string, direction?: string,
 *          country?: string, publicOnly?: boolean}} f
 * @returns {((row: object) => boolean) & {active: boolean}}
 */
export function buildMatcher(f, countryName = (cc) => cc) {
  const terms = parseQuery(f.text);
  const test = (row) => {
    if (f.iface && row.if !== f.iface) return false;
    if (f.service && row.svc !== f.service) return false;
    if (f.direction && row.dir !== f.direction) return false;
    if (f.country && row.cc !== f.country) return false;
    if (f.publicOnly && !row.cc) return false;     // empty cc = not on the internet
    for (const term of terms) {
      if (termMatches(term, row, countryName) === term.negate) return false;
    }
    return true;
  };
  test.active = Boolean(terms.length || f.iface || f.service || f.direction
    || f.country || f.publicOnly);
  return test;
}
