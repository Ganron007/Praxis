/**
 * API client (UI-01): anti-CSRF header on every call, optional Bearer
 * token for remote-auth (tab-scoped sessionStorage only — never
 * persistent web storage), one token-modal retry on 401, polling helpers.
 */

const CLIENT_HEADER = 'x-praxis-client';
const CLIENT_VALUE = 'praxis-web';
let unauthorizedHandler = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

export function getToken() {
  try { return sessionStorage.getItem('praxis-token') || null; } catch { return null; }
}

export function setToken(t) {
  try {
    if (t) sessionStorage.setItem('praxis-token', t);
    else sessionStorage.removeItem('praxis-token');
  } catch { /* private mode — token kept in memory only would not persist; acceptable */ }
}

async function doFetch(method, path, body) {
  const headers = { [CLIENT_HEADER]: CLIENT_VALUE };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const opts = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON error bodies surface as text */ }
  if (!res.ok) {
    const err = new Error(json?.error || text || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return json;
}

export async function api(method, path, body, _retried = false) {
  try {
    return await doFetch(method, path, body);
  } catch (err) {
    if (err.status === 401 && !_retried && unauthorizedHandler) {
      const token = await new Promise(resolve => unauthorizedHandler(resolve));
      if (token) {
        setToken(token);
        return doFetch(method, path, body);
      }
    }
    throw err;
  }
}

/** Simple polling helper: runs fn every ms until stop() is called. */
export function poll(fn, ms) {
  let stopped = false;
  const tick = async () => {
    if (stopped) return;
    try { await fn(); } catch { /* polling must never crash the shell */ }
    if (!stopped) timer = setTimeout(tick, ms);
  };
  let timer = setTimeout(tick, ms);
  return () => { stopped = true; clearTimeout(timer); };
}
