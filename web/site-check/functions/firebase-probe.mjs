// Live Firebase probe proxy for the WASM site. The scanner stays 100%
// offline; only this function (invoked from the report's "Check live"
// button) talks to Firebase, behind strict SSRF validation, a 4.5s
// timeout per request, no redirects and a 64 KiB streaming cap.
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "";
const MAX_BYTES = 65536;
const TIMEOUT_MS = 4500;
const RATE_LIMIT = 10; // requests per minute per IP (in-memory, best effort)
const RATE_WINDOW_MS = 60000;

const RTDB_HOST_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)?\.(firebaseio\.com|firebasedatabase\.app)$/;
const PROJECT_NUM_RE = /^\d{6,16}$/;
const API_KEY_RE = /^AIza[0-9A-Za-z_-]{20,60}$/;
const SHA1_RE = /^[0-9A-F]{40}$/;

const rateHits = new Map();
function rateLimited(req) {
  const ip = req.headers.get("x-nf-client-connection-ip") || req.headers.get("x-forwarded-for") || "unknown";
  const now = Date.now();
  const hits = (rateHits.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  hits.push(now);
  rateHits.set(ip, hits);
  return hits.length > RATE_LIMIT;
}

async function fetchCapped(url, opts = {}) {
  const res = await fetch(url, {
    ...opts,
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (res.status >= 300 && res.status < 400) {
    return { status: res.status, text: "", truncated: false, redirected: true };
  }
  const reader = res.body?.getReader();
  if (!reader) return { status: res.status, text: "", truncated: false };

  const chunks = [];
  let total = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (total + value.byteLength > MAX_BYTES) {
      chunks.push(value.subarray(0, MAX_BYTES - total));
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }
  const buf = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let offset = 0;
  for (const c of chunks) {
    buf.set(c, offset);
    offset += c.byteLength;
  }
  return { status: res.status, text: new TextDecoder().decode(buf), truncated };
}

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Cache-Control": "no-store",
};

export default async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
  if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405, headers: CORS });
  const origin = req.headers.get("origin") || "";
  // Reports opened from the WASM site run in a sandboxed blob iframe and
  // send Origin "null"; the SSRF allowlist below is the real boundary, so
  // only reject an explicit cross-site origin when one is configured.
  if (ALLOWED_ORIGIN && origin && origin !== "null" && origin !== ALLOWED_ORIGIN) {
    return new Response("Forbidden", { status: 403, headers: CORS });
  }
  if (rateLimited(req)) {
    return new Response(JSON.stringify({ error: "rate_limited" }), { status: 429, headers: CORS });
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return new Response("Bad Request", { status: 400, headers: CORS });
  }

  const out = { rtdb: null, remoteConfig: null };

  // 1. RTDB probe (shallow unauthenticated read).
  if (typeof body.dbUrl === "string" && body.dbUrl) {
    try {
      const u = new URL(body.dbUrl);
      if (
        u.protocol === "https:" &&
        !u.port &&
        !u.username &&
        !u.password &&
        RTDB_HOST_RE.test(u.hostname)
      ) {
        const r = await fetchCapped(`https://${u.hostname}/.json?shallow=true`, {
          headers: { Accept: "application/json" },
        });
        if (r.status === 200) {
          let keys = [];
          try {
            const parsed = JSON.parse(r.text);
            if (parsed && typeof parsed === "object") keys = Object.keys(parsed).slice(0, 50);
          } catch {}
          out.rtdb = {
            status: keys.length > 0 ? "public_read" : "public_empty",
            httpStatus: 200,
            keys,
            truncated: r.truncated,
          };
        } else if (r.status === 401 || r.status === 403) {
          out.rtdb = { status: "auth_required", httpStatus: r.status, keys: [], truncated: false };
        } else if (r.status === 423) {
          out.rtdb = { status: "locked", httpStatus: 423, keys: [], truncated: false };
        } else if (r.status === 404) {
          out.rtdb = { status: "not_found", httpStatus: 404, keys: [], truncated: false };
        } else {
          out.rtdb = { status: "unexpected_http", httpStatus: r.status, keys: [], truncated: false };
        }
      }
    } catch {
      out.rtdb = { status: "probe_error", httpStatus: 0, keys: [], truncated: false };
    }
  }

  // 2. Remote Config probe.
  if (
    typeof body.apiKey === "string" && API_KEY_RE.test(body.apiKey) &&
    typeof body.projectNumber === "string" && PROJECT_NUM_RE.test(body.projectNumber)
  ) {
    try {
      const headers = { "Content-Type": "application/json" };
      if (typeof body.packageName === "string" && /^[A-Za-z0-9._-]{2,128}$/.test(body.packageName)) {
        headers["X-Android-Package"] = body.packageName;
      }
      if (typeof body.certSha1 === "string" && SHA1_RE.test(body.certSha1.toUpperCase())) {
        headers["X-Android-Cert"] = body.certSha1.toUpperCase();
      }
      const rcUrl = `https://firebaseremoteconfig.googleapis.com/v1/projects/${body.projectNumber}/namespaces/firebase:fetch?key=${encodeURIComponent(body.apiKey)}`;
      const r = await fetchCapped(rcUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({
          appId: typeof body.appId === "string" && body.appId
            ? body.appId
            : `1:${body.projectNumber}:android:0000000000000000`,
          appInstanceId: "0000000000000000000000",
          packageName: body.packageName || "",
          platformVersion: "34",
          sdkVersion: "21.6.0",
        }),
      });
      if (r.status === 200) {
        const parsed = JSON.parse(r.text);
        const rawEntries = parsed.entries && typeof parsed.entries === "object" ? parsed.entries : {};
        const allKeys = Object.keys(rawEntries);
        const preview = {};
        const urls = new Set();
        for (const k of allKeys.slice(0, 15)) {
          const v = String(rawEntries[k]);
          preview[k] = v.length > 200 ? v.slice(0, 200) + "…" : v;
        }
        for (const v of Object.values(rawEntries)) {
          for (const m of String(v).matchAll(/https?:\/\/[^\s"'<>]+/g)) urls.add(m[0]);
        }
        out.remoteConfig = {
          status: "fetched",
          httpStatus: 200,
          state: parsed.state || "",
          templateVersion: String(parsed.templateVersion ?? ""),
          totalEntries: allKeys.length,
          truncated: r.truncated || allKeys.length > 15,
          entries: preview,
          extractedUrls: [...urls].slice(0, 30),
        };
      } else {
        out.remoteConfig = { status: "unavailable", httpStatus: r.status };
      }
    } catch {
      out.remoteConfig = { status: "probe_error", httpStatus: 0 };
    }
  }

  return Response.json(out, { headers: CORS });
};
