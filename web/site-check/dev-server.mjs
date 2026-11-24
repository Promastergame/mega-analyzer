import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {relayInspection} from './local-relay.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const assets = path.join(project, 'pkg/cmd/analyzer/web/assets');
const legacyRelease = path.join(project, '.tmp/site/site-check-final');
const previousRelease = path.join(project, '.tmp/site/site-check-local-v2');
const latestRelease = path.join(project, '.tmp/site/site-check-local-v3');
const cloudRelease = path.join(project, '.tmp/site/site-check-cloud-final');
const explicitRelease=process.env.SITE_CHECK_RELEASE_DIR;
const releases=explicitRelease?[path.resolve(explicitRelease)]:[path.join(project,'.tmp/site/release'),path.join(project,'dist/web'),cloudRelease,latestRelease,previousRelease,legacyRelease];
const release = releases.find(folder=>fs.existsSync(path.join(folder,'build-info.json')));
if(!release){
  console.error('No built website release found. Run python scripts/build_web_site.py --output .tmp/site/release first, or set SITE_CHECK_RELEASE_DIR to a built release directory.');
  process.exit(1);
}
let manifest;
try{
  manifest=JSON.parse(fs.readFileSync(path.join(release,'build-info.json'),'utf8'));
  if(!manifest.browser_assets?.['wasm-bridge.js'])throw Error('missing browser bridge');
}catch{
  console.error('Invalid website build-info.json. Rebuild with python scripts/build_web_site.py --output .tmp/site/release.');
  process.exit(1);
}
const port = Number(process.env.SITE_CHECK_PORT || 8788);
let backend=process.env.SITE_CHECK_BACKEND_URL;
if(!backend){try{backend=JSON.parse(fs.readFileSync(path.join(project,'web/site-check/.backend.json'),'utf8')).url;}catch{}}
const csp = "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";
const mime = {'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json','.ico':'image/x-icon','.png':'image/png','.wasm':'application/wasm'};
const json = (data,status=200)=>Response.json(data,{status,headers:{'cache-control':'no-store'}});
let active = 0;

const server = http.createServer(async (incoming, outgoing) => {
  const abort = new AbortController();
  outgoing.on('close',()=>{if(!outgoing.writableFinished)abort.abort();});
  try {
    if (!['127.0.0.1','::1','::ffff:127.0.0.1'].includes(incoming.socket.remoteAddress)) {outgoing.writeHead(403);outgoing.end();return;}
    const base = 'http://127.0.0.1:'+port;
    if (!['127.0.0.1:'+port,'localhost:'+port].includes(incoming.headers.host)) {outgoing.writeHead(403);outgoing.end();return;}
    const url = new URL(incoming.url,base);
    let response;
    if (url.pathname === '/_dev/health') response=json({status:'ok',inspection:'remote_only',backendConfigured:!!backend,port});
    else if (url.pathname === '/.netlify/functions/site-inspect' || url.pathname === '/.netlify/functions/site-browser') {
      if (incoming.method !== 'POST') response=json({error:'method_not_allowed'},405);
      else if (incoming.headers.origin && !['http://127.0.0.1:'+port,'http://localhost:'+port].includes(incoming.headers.origin)) response=json({error:'origin_not_allowed'},403);
      else if (active >= 3) response=json({error:'busy'},429);
      else {
        const chunks=[];let bytes=0;
        for await(const chunk of incoming){bytes+=chunk.length;if(bytes>4096)throw Error('request_too_large');chunks.push(chunk);}
        active++;
        try {
          const body=Buffer.concat(chunks);
          let data;try{data=JSON.parse(body.toString('utf8'));}catch{response=json({error:'invalid_request'},400);}
          if(!response)response=await relayInspection(url.pathname.split('/').pop(),data.url,abort.signal,{backend});
        } finally {active--;}
      }
    } else if (incoming.method !== 'GET' && incoming.method !== 'HEAD') response=json({error:'method_not_allowed'},405);
    else if (url.pathname.startsWith('/api/')) response=json({error:'local_file_analysis_only'},404);
    else {
      let content, type;
      if (url.pathname==='/' || /^\/(site-check|full|minecraft|decode|build|machine-code|firmware|diff)\/?$/.test(url.pathname)) {
        content=fs.readFileSync(path.join(assets,'index.html'),'utf8').replace('<script src="/static/app.js" defer>', '<script src="'+manifest.browser_assets['wasm-bridge.js']+'" defer></script>\n<script src="/static/app.js" defer>');
        type=mime['.html'];
      } else {
        const decoded=decodeURIComponent(url.pathname);
        if(decoded.includes('..') || decoded.includes('\\') || decoded.includes('\0'))throw Error('invalid_path');
        const name=path.basename(decoded);
        let source=decoded.startsWith('/static/') && fs.existsSync(path.join(assets,name)) ? path.join(assets,name) : path.join(release,decoded);
        if(!fs.existsSync(source)&&decoded.startsWith('/static/'))source=releases.map(folder=>path.join(folder,decoded)).find(file=>fs.existsSync(file))||source;
        if(!releases.some(folder=>source.startsWith(folder+path.sep))&&!source.startsWith(assets+path.sep))throw Error('invalid_path');
        if(!fs.existsSync(source)||!fs.statSync(source).isFile())response=json({error:'not_found'},404);
        else {
          content=fs.readFileSync(source);type=mime[path.extname(source)]||'application/octet-stream';
          if(source.endsWith('.gz')){outgoing.setHeader('content-encoding','gzip');type=source.includes('.wasm.')?'application/wasm':'application/json';}
        }
      }
      if(!response) response=new Response(content,{headers:{'content-type':type}});
    }
    outgoing.setHeader('content-security-policy',csp);
    outgoing.setHeader('x-content-type-options','nosniff');
    outgoing.setHeader('referrer-policy','no-referrer');
    outgoing.setHeader('cache-control','no-store');
    for(const [key,value]of response.headers)outgoing.setHeader(key,value);
    outgoing.writeHead(response.status);if(incoming.method==='HEAD')outgoing.end();else outgoing.end(Buffer.from(await response.arrayBuffer()));
  } catch(error) {
    if(outgoing.destroyed)return;
    outgoing.writeHead(error.message==='request_too_large'?413:502,{'content-type':'application/json'});
    outgoing.end(JSON.stringify({error:['blocked_address','invalid_url','request_too_large'].includes(error.message)?error.message:'source_unavailable'}));
    console.error('Local inspection:',error.message);
  }
});
server.listen(port,'127.0.0.1',()=>console.log('Local website inspector: http://127.0.0.1:'+port+'/site-check'));
for(const signal of ['SIGTERM','SIGINT'])process.on(signal,()=>server.close(()=>process.exit(0)));
