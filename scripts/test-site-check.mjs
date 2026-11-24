import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {browserTransferLimit} from '../web/site-check/functions/lib/browser.mjs';
import { normalizeURL, publicIP, publicAddresses, htmlInfo, traceURL, pageRequests } from '../web/site-check/functions/lib/inspect.mjs';
import handler from '../web/site-check/functions/site-inspect.mjs';
import {remotePreview} from '../web/site-check/functions/lib/remote-preview.mjs';

test('documented browser transfer budgets match the limit returned in reports',()=>{
  const budget=browserTransferLimit/(1024*1024);
  for(const file of ['web-wasm.md','site-check-local.md']){
    const docs=readFileSync(new URL('../docs/'+file,import.meta.url),'utf8');
    assert.match(docs,new RegExp('\\b'+budget+' MiB (?:total transfer|transfer budget)'));
  }
});

test('public URL policy rejects local, credential, alternate-scheme and encoded-IP targets', () => {
  for (const value of ['http://127.0.0.1', 'http://2130706433', 'http://0x7f000001', 'http://[::1]', 'http://[::ffff:127.0.0.1]', 'http://10.0.0.1', 'http://169.254.169.254/latest', 'http://localhost', 'http://foo.internal', 'https://example.com:8080', 'file:///C:/secret', 'javascript:alert(1)', 'https://user:pass@example.com']) assert.throws(() => normalizeURL(value), value);
  assert.equal(normalizeURL('Example.com/test#hash').href,'https://example.com/test');
  assert.equal(normalizeURL('../next', 'https://example.com/a/b').href,'https://example.com/next');
  assert.equal(normalizeURL('https://пример.рф').hostname,'xn--e1afmkfd.xn--p1ai');
  for (const ip of ['192.168.1.1','100.64.0.1','198.18.0.1','192.0.2.1','224.1.2.3','::','fc00::1','fe80::1','2001:db8::1','2002:7f00:1::','3fff::1']) assert.equal(publicIP(ip),false,ip);
  for (const ip of ['8.8.8.8','1.1.1.1','2001:4860:4860::8888']) assert.equal(publicIP(ip),true,ip);
});
test('mixed public/private DNS answers cannot bypass validation', async () => {
  await assert.rejects(publicAddresses('example.com',async()=>[{address:'1.1.1.1',family:4},{address:'127.0.0.1',family:4}]),/blocked_address/);
  assert.equal((await publicAddresses('example.com',async()=>[{address:'1.1.1.1',family:4}]))[0].address,'1.1.1.1');
});
test('HTML parsing respects comments, decodes entities and records script hints without executing them', () => {
  const parsed = htmlInfo('<!-- <meta http-equiv="refresh" content="0;url=https://bad.example.com"> --><title>A &amp; B</title><meta content="2; URL=\'/next?a=1&amp;b=2\'" HTTP-EQUIV="Refresh"><body>Hello <script>window.location.replace("https://next.example.com"); throw Error("executed")</script><style>secret</style> world</body>');
  assert.equal(parsed.title,'A & B'); assert.deepEqual(parsed.refresh,{url:'/next?a=1&b=2',delay:2});
  assert.equal(parsed.text,'Hello world'); assert.deepEqual(parsed.scriptCandidates,['https://next.example.com']);
  assert.equal(htmlInfo('<title>Website title</title><body><svg><title>Open menu</title></svg></body>').title,'Website title');
});
const response = (status, headers={},body='') => ({status,headers,body:Buffer.from(body),ip:'1.1.1.1',truncated:false});
test('trace follows relative HTTP and HTML hops and stops with preserved evidence at blocked destinations', async () => {
  const calls=[];
  const result=await traceURL('https://one.example.com/start',{request:async url=>{calls.push(url);return calls.length===1?response(302,{location:'/middle'}):calls.length===2?response(200,{'content-type':'text/html'},'<meta http-equiv="refresh" content="0;url=https://two.example.com/end">'):response(301,{location:'http://127.0.0.1/private'});}});
  assert.deepEqual(calls,['https://one.example.com/start','https://one.example.com/middle','https://two.example.com/end']);
  assert.equal(result.hops[1].type,'meta_refresh'); assert.equal(result.stop,'blocked_address');
  assert.equal(result.hops[2].next,'http://127.0.0.1/private');
});
test('cycles, hop budgets, errors and non-HTML final responses are explicit', async () => {
  const loop=await traceURL('https://example.com',{request:async()=>response(302,{location:'/'})}); assert.equal(loop.stop,'redirect_loop'); assert.equal(loop.hops.length,1);
  let counter=0;const limited=await traceURL('https://example.com',{request:async()=>response(302,{location:'/'+(++counter)})}); assert.equal(limited.stop,'redirect_limit'); assert.equal(limited.hops.length,20);
  const failed=await traceURL('https://example.com',{request:async()=>{throw Error('request_timeout');}});assert.equal(failed.stop,'request_timeout');
  const nonhtml=await traceURL('https://example.com',{request:async()=>response(200,{'content-type':'image/png'},'not html')});assert.equal(nonhtml.page,null);
});
test('resource inspection records real responses, resolves base URLs and blocks redirect attempts to private addresses',async()=>{
  const page={url:'https://example.com/index',...htmlInfo('<base href="/assets/"><script src="app.js"></script><script src="app.js"></script><link rel="stylesheet" href="theme.css"><img src="http://127.0.0.1/private"><img src="data:image/png;base64,AAAA">')};
  const calls=[];
  const result=await pageRequests({hops:[{url:page.url,status:200}],page},{request:async url=>{calls.push(url);return url.endsWith('app.js')?response(302,{location:'https://cdn.example.com/app.js'}):response(200,{},'asset');}});
  assert.equal(result.rows[0].type,'document');
  assert.ok(calls.includes('https://example.com/assets/app.js'));assert.ok(calls.includes('https://cdn.example.com/app.js'));
  assert.equal(calls.filter(url=>url==='https://example.com/assets/app.js').length,1);
  assert.ok(result.rows.some(row=>row.status===302&&row.type==='script'));
  assert.ok(result.rows.some(row=>row.type==='stylesheet'&&row.status===200));
  assert.ok(result.rows.some(row=>row.url==='http://127.0.0.1/private'&&row.blocked==='blocked_address'));
  assert.ok(!calls.some(url=>url.includes('127.0.0.1')));assert.equal(result.scope.scriptsExecuted,false);
});
test('resource limits and cancellation leave explicit partial coverage',async()=>{
  const trace={hops:[{url:'https://example.com',status:200}],page:{url:'https://example.com',resources:[{url:'/a',type:'image'},{url:'/b',type:'image'}]}};
  const result=await pageRequests(trace,{maxResources:1,request:async()=>response(200)});
  assert.equal(result.scope.resourcesFound,2);assert.equal(result.scope.resourcesChecked,1);assert.equal(result.scope.capped,true);
  const controller=new AbortController();controller.abort();let calls=0;
  const canceled=await pageRequests(trace,{signal:controller.signal,request:async()=>{calls++;return response(200);}});
  assert.equal(calls,0);assert.equal(canceled.rows.length,1);
});

test('function refuses cross-origin, huge and malformed requests without contacting a target', async () => {
  const request=(body,headers={})=>new Request('https://mega-analyzer.lol/.netlify/functions/site-inspect',{method:'POST',headers:{'content-type':'application/json',...headers},body});
  assert.equal((await handler(request('{}',{origin:'https://other.example.com'}))).status,403);
  assert.equal((await handler(request('a'.repeat(5000)))).status,413);
  assert.equal((await handler(request('{broken'))).status,400);
  assert.equal((await handler(request('{"url":"http://127.0.0.1"}'))).status,400);
  assert.equal((await handler(new Request('https://mega-analyzer.lol/.netlify/functions/site-inspect'))).status,405);
});

test('remote capture contacts only preview services and reuses its bounded cache',async()=>{
  const calls=[];
  const dependencies={json:async url=>{calls.push(url);return {data:{status:'success',data:{url:'https://capture.example.com/',title:'Captured page',screenshot:{url:'https://iad.microlink.io/capture.png'}}}};},request:async url=>{calls.push(url);return response(200,{'content-type':'image/png'},'png fixture');}};
  const result=await remotePreview('https://capture.example.com',AbortSignal.timeout(1000),dependencies);
  assert.equal(result.provider,'Microlink');assert.match(result.screenshot,/^data:image\/png;base64,/);assert.equal(result.scope.networkLogAvailable,false);
  assert.ok(calls.every(url=>new URL(url).hostname.endsWith('microlink.io')));
  const before=calls.length;assert.equal((await remotePreview('https://capture.example.com',undefined,dependencies)).cached,true);assert.equal(calls.length,before);
});
test('provider failure falls back to a remote image, while redirects off a provider stay blocked',async()=>{
  const calls=[];
  const result=await remotePreview('https://fallback.example.com',undefined,{json:async()=>{throw Error('source_http_429');},request:async url=>{calls.push(url);return response(200,{'content-type':'image/png'},'fallback fixture');}});
  assert.equal(result.provider,'Thum.io');assert.ok(calls.every(url=>url.startsWith('https://image.thum.io/')));
  await assert.rejects(remotePreview('https://off-provider.example.com',undefined,{json:async()=>{throw Error('source_unavailable');},request:async()=>response(302,{location:'https://target.example.com/image.png'})}),/screenshot_unavailable/);
});

if (process.env.SITE_CHECK_TEST_CHROME) test('cloud browser records HTTP and JS hops, blocks private/POST requests and captures the rendered page', async () => {
  const {browseSite}=await import('../web/site-check/functions/lib/browser.mjs');
  const result=await browseSite('https://one.example.com/start',AbortSignal.timeout(30000),process.env.SITE_CHECK_TEST_CHROME,async url=>{
    const parsed=normalizeURL(url);
    if(parsed.pathname==='/start') return response(302,{location:'/js'});
    if(parsed.pathname==='/js') return response(200,{'content-type':'text/html'},'<script>location.replace("https://two.example.com/final")</script>');
    return response(200,{'content-type':'text/html'},'<title>Cloud fixture</title><h1>Rendered in the cloud</h1><script>fetch("http://127.0.0.1/private");fetch("/post",{method:"POST"});console.log("fixture console")</script>');
  });
  assert.equal(result.title,'Cloud fixture');assert.equal(result.finalURL,'https://two.example.com/final');
  assert.ok(result.activity.some(row=>row.status===302));assert.ok(result.navigations.some(row=>row.url.endsWith('/final')));
  assert.ok(result.activity.some(row=>row.blocked==='blocked_address'));assert.ok(result.activity.some(row=>row.method==='POST'&&row.blocked));
  assert.match(result.screenshot,/^data:image\/png;base64,/);assert.match(result.text,/Rendered in the cloud/);
});
