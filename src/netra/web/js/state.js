// Shared state and a tiny message bus.
//
// The screens (traffic, addresses, statistics...) do not import each other.
// When one needs another to do something it sends a message:
//
//   emit('open-address', ip)     show the details panel for an address
//   emit('open-packet', id)      show the details panel for a packet
//   emit('set-filter', text)     go to Traffic with this filter
//   emit('show-view', name)      switch screen
//   emit('data-cleared')         saved data was deleted
//   emit('marks-changed')        a label or watchlist flag changed
//   emit('tick', data)           the once-a-second update from the server
//   emit('text-size-changed')    the user picked another text size
//   emit('packet-opened', row)   the details panel is showing this packet

/** Values every module may read. Filled in by main.js at start-up. */
export const app = {
  view: 'traffic',     // which screen is showing
  viewArg: '',         // what follows the screen name in the address, e.g. a lesson id
  countries: {},       // "US" -> "United States of America"
  logos: {},           // network number -> logo name in logos.svg, e.g. 15169 -> "google"
  capture: {},         // capture mode as reported by the server
  settings: {},
  paused: false,
  demo: false,
  started: 0,          // when this session began (Unix seconds)
  rates: [],           // [second, bytes in, bytes out, packets] for the last 5 min
  interfaces: [],      // interface names seen so far
  unit: 1,             // pixels per design unit (grows with the text size)
};

const listeners = new Map();

export function on(event, handler) {
  if (!listeners.has(event)) listeners.set(event, []);
  listeners.get(event).push(handler);
}

export function emit(event, data) {
  for (const handler of listeners.get(event) || []) handler(data);
}

export const countryName = (cc) => app.countries[cc] || cc || '';

/** Plain-language names for the kinds of address. */
export const SCOPES = {
  public: 'Internet', private: 'Local network', loopback: 'This computer',
  multicast: 'Group broadcast (multicast)', broadcast: 'Broadcast',
  'link-local': 'Local link', shared: 'Carrier / VPN shared range',
  unspecified: 'Unspecified', unknown: 'Unknown',
};
