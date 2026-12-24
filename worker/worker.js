/**
 * ELITE PROXY INTELLIGENCE - echo endpoint (Cloudflare Worker)
 *
 * The engine may only measure privacy, latency and throughput against an
 * endpoint its operator owns (spec section 6).  This is that endpoint.
 *
 *   GET /ip            -> {"ip": "<client ip>", "headers": {...}}
 *   GET /bytes?n=NNN   -> NNN zero bytes (max 1 MiB) for a throughput reading
 *   GET /health        -> {"ok": true}
 *
 * Deploy it as its own worker so it has nothing to do with any other site.
 * The engine reads its URL from ELITE_ECHO_URL / config/settings.py.
 */
const MAX_BYTES = 1024 * 1024;

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

const OPEN_PATHS = new Set(["/health"]);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    // A public echo endpoint anyone can hammer is a liability: /ip and /bytes
    // require the shared secret that the nightly runs already carry.
    if (!OPEN_PATHS.has(url.pathname)) {
      const expected = env && env.ELITE_ECHO_SECRET;
      if (expected && request.headers.get("X-Elite-Key") !== expected) {
        return json({ error: "unauthorized" }, 401);
      }
    }
    const headers = {};
    for (const [key, value] of request.headers) headers[key] = value;

    if (url.pathname === "/ip") {
      return json({
        ip: request.headers.get("CF-Connecting-IP"),
        headers,
        method: request.method,
        path: url.pathname,
        colo: request.cf ? request.cf.colo : null,
      });
    }

    if (url.pathname === "/bytes") {
      const requested = parseInt(url.searchParams.get("n") || "262144", 10);
      const size = Math.max(1, Math.min(Number.isFinite(requested) ? requested : 262144, MAX_BYTES));
      return new Response(new Uint8Array(size), {
        status: 200,
        headers: { "content-type": "application/octet-stream", "cache-control": "no-store" },
      });
    }

    if (url.pathname === "/health") return json({ ok: true });

    return json({ ok: true, endpoints: ["/ip", "/bytes?n=262144", "/health"] });
  },
};
