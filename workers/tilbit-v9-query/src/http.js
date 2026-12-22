import { CORS_HEADERS, SECURITY_HEADERS } from "./constants.js";

export function json(obj, status = 200, extraHeaders = {}) {
  const cache = status === 200 ? "public, max-age=300" : "no-store";
  return new Response(JSON.stringify(obj, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cache,
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

export function errJson(code, error, status = 400, context = {}, extraHeaders = {}) {
  return json({ error, code, ...context }, status, { "Cache-Control": "no-store", ...extraHeaders });
}

export function textResp(body, status = 200, contentType = "text/plain; charset=utf-8") {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": contentType,
      "Cache-Control": status === 200 ? "public, max-age=300" : "no-store",
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
    },
  });
}

export function attachStandardHeaders(resp, extra = {}) {
  const headers = new Headers(resp.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  for (const [k, v] of Object.entries(extra)) {
    headers.set(k, v);
  }
  return new Response(resp.body, { status: resp.status, headers });
}
