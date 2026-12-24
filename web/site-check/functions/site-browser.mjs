import { browseSite } from './lib/browser.mjs';
import {remotePreview} from './lib/remote-preview.mjs';

export const config = {rateLimit: {windowLimit: 3, windowSize: 60, aggregateBy: ['ip', 'domain']}};
const headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'};
export default async function handler(req) {
  const json = (data, status = 200) => Response.json(data, {status, headers});
  if (req.method !== 'POST') return json({error: 'method_not_allowed'}, 405);
  if (req.headers.get('origin') && req.headers.get('origin') !== new URL(req.url).origin) return json({error: 'origin_not_allowed'}, 403);
  if (!req.headers.get('content-type')?.includes('application/json')) return json({error: 'invalid_request'}, 400);
  if (Number(req.headers.get('content-length') || 0) > 4096) return json({error: 'request_too_large'}, 413);
  const signal = AbortSignal.any([req.signal, AbortSignal.timeout(45000)]);
  try {
    const reader = req.body?.getReader();
    if (!reader) return json({error: 'invalid_request'}, 400);
    const chunks = []; let size = 0;
    while (true) { const {done, value} = await reader.read(); if (done) break; size += value.length; if (size > 4096) { await reader.cancel(); return json({error: 'request_too_large'}, 413); } chunks.push(Buffer.from(value)); }
    let body;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return json({error: 'invalid_request'}, 400); }
    try{
      const capture=await browseSite(body.url,signal);
      if(!capture.screenshot||(!capture.text?.trim()&&capture.screenshot.length<60000)){const error=Error('capture_incomplete');error.browserStage='capture';throw error;}
      return json({...capture,provider:'Netlify Chromium',scope:{...capture.scope,networkLogAvailable:true}});
    }catch(error){
      if(['invalid_url','blocked_address'].includes(error.message)||signal.aborted)throw error;
      const stage=error.browserStage||'runtime';
      console.error('Cloud browser unavailable:',stage);
      const capture=await remotePreview(body.url,signal);
      return json({...capture,warnings:[...(capture.warnings||[]),'native_browser_unavailable'],browserStage:stage});
    }
  } catch (error) {
    console.error('site-browser failed:',error.name);
    return json({error: ['invalid_url', 'blocked_address'].includes(error.message) ? error.message : signal.aborted ? 'request_timeout' : 'browser_unavailable'}, 502);
  }
}
