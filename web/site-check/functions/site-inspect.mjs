import { inspectSite, normalizeURL } from './lib/inspect.mjs';

export const config = {rateLimit: {windowLimit: 12, windowSize: 60, aggregateBy: ['ip', 'domain']}};
const headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer'};
const json = (value, status = 200) => Response.json(value, {status, headers});

export default async function handler(req) {
  if (req.method !== 'POST') return json({error: 'method_not_allowed'}, 405);
  const origin = req.headers.get('origin');
  if (origin && origin !== new URL(req.url).origin) return json({error: 'origin_not_allowed'}, 403);
  if (!req.headers.get('content-type')?.includes('application/json')) return json({error: 'invalid_request'}, 400);
  const signal = AbortSignal.any([req.signal, AbortSignal.timeout(45000)]);
  try {
    const reader = req.body?.getReader();
    if (!reader) return json({error: 'invalid_request'}, 400);
    const chunks = []; let size = 0;
    while (true) { const {done, value} = await reader.read(); if (done) break; size += value.length; if (size > 4096) { await reader.cancel(); return json({error: 'request_too_large'}, 413); } chunks.push(Buffer.from(value)); }
    let body;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return json({error: 'invalid_request'}, 400); }
    const url = normalizeURL(body.url);
    if (body.action && body.action !== 'inspect') return json({error: 'invalid_request'}, 400);
    const report=await inspectSite(url.href,signal);
    report.scope={...report.scope,execution:'cloud',provider:'Netlify'};
    return json(report);
  } catch (error) {
    const code = ['invalid_url', 'blocked_address'].includes(error.message) ? error.message : signal.aborted ? 'request_timeout' : 'source_unavailable';
    return json({error: code}, ['invalid_url', 'blocked_address'].includes(code) ? 400 : 502);
  }
}
