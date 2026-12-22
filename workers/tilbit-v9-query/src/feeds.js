import { UA } from "./constants.js";

const FAILURE_THRESHOLD = 3;
const COOLDOWN_MS = 30000;
const DEFAULT_TIMEOUT_MS = 8000;

const _circuits = new Map();

export function resetCircuits() {
  _circuits.clear();
}

export function getCircuitStates() {
  const out = {};
  const now = Date.now();
  for (const [host, st] of _circuits.entries()) {
    out[host] = {
      failures: st.failures,
      open: now < st.openUntil,
      open_remaining_ms: Math.max(0, st.openUntil - now),
    };
  }
  return out;
}

const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

function hostKey(url) {
  try { return new URL(url).host; } catch (_) { return "unknown"; }
}

export async function fetchJson(url, init, fetchImpl = fetch) {
  const host = hostKey(url);
  const now = Date.now();
  const st = _circuits.get(host) || { failures: 0, openUntil: 0 };

  if (now < st.openUntil) {
    return { status: 503, body: null, text: "upstream_circuit_open", circuit_open: true };
  }

  try {
    const signal = (init && init.signal) || AbortSignal.timeout(DEFAULT_TIMEOUT_MS);
    const r = await fetchImpl(url, { ...init, signal, headers: { ...UA, ...(init && init.headers) } });
    const text = await r.text();
    let body = null;
    try { body = JSON.parse(text); } catch (_) {}
    const transient = r.status >= 500 || r.status === 429 || (r.status === 200 && body === null);
    if (transient) {
      st.failures += 1;
      if (st.failures >= FAILURE_THRESHOLD) st.openUntil = Date.now() + COOLDOWN_MS;
      _circuits.set(host, st);
    } else {
      _circuits.set(host, { failures: 0, openUntil: 0 });
    }
    return { status: r.status, body, text: body === null ? text.slice(0, 500) : undefined };
  } catch (e) {
    st.failures += 1;
    if (st.failures >= FAILURE_THRESHOLD) st.openUntil = Date.now() + COOLDOWN_MS;
    _circuits.set(host, st);
    return { status: null, body: null, text: String(e) };
  }
}

export async function fetchJsonRetry(url, init, attempts = 3, fetchImpl = fetch) {
  let last;
  for (let a = 0; a < attempts; a++) {
    last = await fetchJson(url, init, fetchImpl);
    if (last.circuit_open) return last;
    const transient = last.status === null || last.status >= 500 || last.status === 429 || (last.status === 200 && last.body === null);
    if (!transient) return last;
    if (a < attempts - 1) await sleep(350 * (a + 1));
  }
  return last;
}
