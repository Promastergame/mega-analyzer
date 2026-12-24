import puppeteer from 'puppeteer-core';
import chromium from '@sparticuz/chromium';
import { normalizeURL, requestURL } from './inspect.mjs';

export const browserTransferLimit = 32 * 1024 * 1024;

// The Chromium socket layer has an unusable proxy. Every allowed page request
// is fulfilled by our DNS-pinned HTTP client; background traffic cannot bypass
// URL/IP checks. The browser receives no user cookies or local files.
export async function browseSite(value, signal, executablePath, request = requestURL) {
  const input = normalizeURL(value).href, started = Date.now();
  chromium.setGraphicsMode = false;
  let executable;
  try{executable=executablePath||await chromium.executablePath();}catch(error){error.browserStage='binary';throw error;}
  let browser;
  try{browser = await puppeteer.launch({
    args: [...chromium.args, '--proxy-server=http://127.0.0.1:9', '--proxy-bypass-list=<-loopback>', '--disable-background-networking', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'],
    executablePath: executable, headless: 'shell',
    defaultViewport: {width: 1200, height: 900, deviceScaleFactor: 1},
  });}catch(error){error.browserStage='launch';throw error;}
  const pending = new Set(), activity = [], navigations = [], consoleMessages = [];
  let bytes = 0, stop = 'observation_window_ended',closing=false,active=0;
  const waiting=[];
  const acquire=()=>new Promise(done=>{
    const enter=()=>{active++;done(()=>{active--;waiting.shift()?.();});};
    if(active<6)enter();else waiting.push(enter);
  });
  const transferLimit=browserTransferLimit;
  const consumeBytes=count=>{if(bytes+count>transferLimit)return false;bytes+=count;return true;};
  const abort = () => { void browser.close().catch(() => {}); };
  signal?.addEventListener('abort', abort, {once: true});
  let stage='page';
  try {
    // This process owns a fresh temporary profile. Serverless single-process
    // Chromium does not reliably support a second incognito browser context.
    const context = browser.defaultBrowserContext();
    const page = await context.newPage();
    stage='network_setup';
    page.setDefaultTimeout(15000);
    await page.setBypassServiceWorker(true);
    const cdp = await page.createCDPSession();
    await cdp.send('Browser.setDownloadBehavior', {behavior: 'deny', browserContextId: context.id});
    await cdp.send('Network.enable');
    await cdp.send('Network.setBlockedURLs', {urls: ['ws://*', 'wss://*']});
    context.on('targetcreated', async target => { if (target.type() === 'page' && target !== page.target()) { const popup = await target.page(); await popup?.close().catch(() => {}); } });
    page.on('dialog', dialog => { void dialog.dismiss(); });
    page.on('console', message => { if (consoleMessages.length < 20) consoleMessages.push({type: message.type(), text: message.text().slice(0, 350)}); });
    page.on('framenavigated', frame => { if (frame === page.mainFrame() && frame.url() !== 'about:blank' && navigations.length < 24) navigations.push({url: frame.url(), ms: Date.now() - started}); });
    await page.setRequestInterception(true);
    stage='navigation';
    page.on('request', req => {
      const task = (async () => {
        const release=await acquire();
        try{
        if(closing||signal?.aborted){await req.abort().catch(()=>{});return;}
        const row = {url: req.url().slice(0, 2048), method: req.method(), resource: req.resourceType(), main: req.isNavigationRequest() && req.frame() === page.mainFrame(), ms: Date.now() - started};
        if (activity.length >= 100 || bytes >= transferLimit || Date.now() - started > 30000 || req.method() !== 'GET' || (row.main && activity.filter(r => r.main).length >= 12)) {
          row.blocked = 'budget_or_method'; if (activity.length < 110) activity.push(row);
          stop = 'activity_limited'; await req.abort().catch(() => {}); return;
        }
        activity.push(row);
        if (req.url().startsWith('data:')) { await req.continue().catch(() => {}); return; }
        const resourceLimit=row.resource==='script'?16*1024*1024:row.resource==='stylesheet'?4*1024*1024:2*1024*1024;
        try {
          const response = await request(req.url(), {signal, timeout: 6500, maxBytes:resourceLimit, truncate: false,consumeBytes});
          row.status = response.status; row.ip = response.ip; row.bytes = response.body.length;
          const headers = Object.fromEntries(Object.entries(response.headers).filter(([key]) => !['set-cookie', 'content-length', 'content-encoding', 'transfer-encoding', 'connection'].includes(key)).map(([key, value]) => [key, Array.isArray(value) ? value.join(', ') : value]));
          if (headers.location) row.next = new URL(headers.location, req.url()).href;
          await req.respond({status: response.status, headers, body: response.body});
        } catch (error) { row.blocked = error.message === 'blocked_address' ? 'blocked_address' : error.message==='transfer_limit'?'transfer_limit':error.message==='response_too_large'?'body_limit':'request_failed'; await req.abort().catch(() => {}); }
        }finally{release();}
      })().catch(() => {});
      pending.add(task); void task.finally(() => pending.delete(task));
    });
    try { await page.goto(input, {waitUntil: 'domcontentloaded', timeout: 18000}); }
    catch { stop = 'navigation_incomplete'; }
    // Observe automatic JS/meta redirects for a bounded window, without clicks.
    const until = Math.min(Date.now() + 6000, started + 30000);
    while (Date.now() < until && !signal?.aborted) await new Promise(done => setTimeout(done, 250));
    if (signal?.aborted) throw Error('request_timeout');
    let title = '', text = '', screenshot = null;
    try {
      title = await page.title();
      text = await page.evaluate(() => (document.body?.innerText || '').slice(0, 2400));
      const image = await page.screenshot({type: 'png'});
      if (image.length < 3 * 1024 * 1024) screenshot = 'data:image/png;base64,' + Buffer.from(image).toString('base64');
    } catch { stop = 'capture_incomplete'; }
    return {checkedAt: new Date().toISOString(), input, finalURL: page.url(), title, text, screenshot, activity, navigations, console: consoleMessages, stop,
      scope: {execution: 'cloud', scriptsExecuted: true, observationSeconds: 6, clicksPerformed: false, cookies: false, viewport: {width: 1200, height: 900}, requestLimit: 100, transferLimit,concurrentRequests:6}};
  } catch(error){error.browserStage=stage;throw error;} finally {
    closing=true;
    signal?.removeEventListener('abort', abort);
    await browser.close().catch(() => {});
    await Promise.allSettled([...pending]);
  }
}
