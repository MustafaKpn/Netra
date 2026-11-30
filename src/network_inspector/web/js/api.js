// Talking to the local server.

/**
 * GET when `body` is omitted, otherwise POST it as JSON.
 * Rejects with a readable Error when the server says no.
 */
export async function api(path, body) {
  const options = body === undefined ? {} : {
    method: 'POST',
    body: JSON.stringify(body),
    // The custom header proves the request came from this page (the server
    // refuses POSTs without it).
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'network-inspector' },
  };
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}
