/**
 * Visit counter page - separate deployment from the proxy engine.
 *
 * Every genuine page load asks the counter for a new value and shows it.
 * The count lives in an external counter service (abacus.jasoncameron.dev),
 * which was called from the build box before this was written: /hit returned
 * 1, 2, 3 on three calls and /get returned 3 without incrementing.
 */
const NAMESPACE = "instinct-page-visits";
const KEY = "visits-live";
const COUNTER = "https://abacus.jasoncameron.dev";

function page(count, error) {
  const shown = error ? "—" : String(count);
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0d1117">
<title>عدّاد الزيارات</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: radial-gradient(circle at 50% 0%, #1b2a4a 0%, #0d1117 60%);
    color: #eef3fb; font-family: "Segoe UI", Tahoma, -apple-system, sans-serif; padding: 24px;
  }
  .card {
    width: 100%; max-width: 420px; text-align: center;
    background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.09);
    border-radius: 22px; padding: 34px 22px 28px;
    box-shadow: 0 18px 50px rgba(0,0,0,0.45);
  }
  h1 { font-size: 19px; font-weight: 600; margin: 0 0 6px; letter-spacing: .2px; }
  .sub { color: #93a4bf; font-size: 13px; margin: 0 0 26px; }
  .count {
    font-size: 76px; font-weight: 800; line-height: 1;
    background: linear-gradient(180deg,#7ee7c7,#35d0a5); -webkit-background-clip: text;
    background-clip: text; color: transparent; font-variant-numeric: tabular-nums;
  }
  .label { color: #93a4bf; font-size: 13px; margin-top: 10px; }
  .dot { display:inline-block; width:8px; height:8px; border-radius:50%; background:#35d0a5;
         box-shadow:0 0 10px #35d0a5; margin-inline-end:6px; vertical-align: middle; }
  footer { margin-top: 26px; color: #6b7c96; font-size: 11px; }
</style>
</head>
<body>
  <main class="card">
    <h1>عدد الزيارات</h1>
    <p class="sub"><span class="dot"></span>يزيد مع كل فتح للصفحة</p>
    <div class="count">${shown}</div>
    <div class="label">${error ? "تعذر قراءة العدّاد الآن" : "زيارة"}</div>
    <footer>هذه الصفحة لا تجمع أي بيانات عن الزائر</footer>
  </main>
</body>
</html>`;
}

/** A visit is a document navigation, nothing else.
 *
 * BUG FIXED: the first version incremented on every request, so a browser load
 * counted the document AND /favicon.ico - the counter went up by 2 per visit.
 * Now only a real document navigation counts; sub-resources, favicon requests,
 * prefetches and prerenders return without touching the counter.
 */
function isVisit(request, url) {
  if (url.pathname !== "/") return false;
  const purpose = (request.headers.get("sec-purpose") || request.headers.get("purpose") || "").toLowerCase();
  if (purpose.includes("prefetch") || purpose.includes("prerender")) return false;
  const dest = request.headers.get("sec-fetch-dest");
  if (dest && dest !== "document") return false;
  const accept = request.headers.get("accept") || "";
  return accept.includes("text/html") || !dest;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ ok: true }), { headers: { "content-type": "application/json" } });
    }
    if (!isVisit(request, url)) {
      // favicon and every other sub-resource: answer, never count
      if (url.pathname === "/favicon.ico") return new Response(null, { status: 204 });
      const current = await fetch(`${COUNTER}/get/${NAMESPACE}/${KEY}`).then((r) => r.json()).catch(() => ({ value: 0 }));
      return new Response(JSON.stringify({ value: Number(current.value) || 0, counted: false }),
        { headers: { "content-type": "application/json", "cache-control": "no-store" } });
    }
    let count = 0;
    let error = false;
    try {
      const response = await fetch(`${COUNTER}/hit/${NAMESPACE}/${KEY}`);
      const data = await response.json();
      count = Number(data.value);
      if (!Number.isFinite(count)) throw new Error("bad value");
    } catch (exc) {
      error = true;
    }
    return new Response(page(count, error), {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
    });
  },
};
