import { MAX_BODY_BYTES, RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_MS } from "./constants.js";
import { errJson } from "./http.js";

const _buckets = new Map();

export function resetRateLimiter() {
  _buckets.clear();
}

function getClientKey(request) {
  const cfIp = request.headers.get("cf-connecting-ip");
  if (cfIp) return cfIp.trim();
  const xff = request.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0].trim();
  return "anon";
}

export function checkRateLimit(request, opts = {}) {
  const now = opts.now ?? Date.now();
  const windowMs = opts.windowMs ?? RATE_LIMIT_WINDOW_MS;
  const maxReq = opts.maxRequests ?? RATE_LIMIT_MAX_REQUESTS;
  const key = getClientKey(request);

  if (_buckets.size > 5000) {
    const cutoff = now - windowMs;
    for (const [k, stamps] of _buckets.entries()) {
      const kept = stamps.filter((t) => t > cutoff);
      if (kept.length === 0) _buckets.delete(k);
      else _buckets.set(k, kept);
    }
  }

  const cutoff = now - windowMs;
  const existing = (_buckets.get(key) || []).filter((t) => t > cutoff);
  if (existing.length >= maxReq) {
    const oldest = existing[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    _buckets.set(key, existing);
    return {
      allowed: false,
      retryAfterSec,
      response: errJson(
        "RATE_LIMIT_EXCEEDED",
        `Rate limit exceeded (${maxReq} requests per ${Math.round(windowMs / 1000)}s). Retry after ${retryAfterSec}s.`,
        429,
        { retry_after_seconds: retryAfterSec },
        { "Retry-After": String(retryAfterSec) }
      ),
    };
  }
  existing.push(now);
  _buckets.set(key, existing);
  return { allowed: true, remaining: Math.max(0, maxReq - existing.length) };
}

export async function guardPostBody(request, maxBytes = MAX_BODY_BYTES) {
  const cl = request.headers.get("content-length");
  if (cl !== null && cl.trim() !== "") {
    const declared = Number(cl);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return {
        ok: false,
        response: errJson(
          "PAYLOAD_TOO_LARGE",
          `Request body exceeds maximum allowed size of ${maxBytes} bytes.`,
          413,
          { max_bytes: maxBytes }
        ),
      };
    }
  }

  const ct = request.headers.get("content-type");
  if (ct && !ct.toLowerCase().includes("application/json") && !ct.toLowerCase().includes("+json")) {
    return {
      ok: false,
      response: errJson(
        "UNSUPPORTED_MEDIA_TYPE",
        "Content-Type must be application/json for POST requests.",
        415
      ),
    };
  }

  let total = 0;
  const chunks = [];
  if (request.body) {
    const reader = request.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch (_) {}
        return {
          ok: false,
          response: errJson(
            "PAYLOAD_TOO_LARGE",
            `Request body exceeds maximum allowed size of ${maxBytes} bytes.`,
            413,
            { max_bytes: maxBytes }
          ),
        };
      }
      chunks.push(value);
    }
  }

  const buf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    buf.set(c, offset);
    offset += c.byteLength;
  }

  const cloned = new Request(request.url, {
    method: request.method,
    headers: request.headers,
    body: total > 0 ? buf : "",
  });
  return { ok: true, request: cloned, bytes: total };
}

export function validateCoords(lat, lon) {
  return Number.isFinite(lat) && Number.isFinite(lon) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180;
}
