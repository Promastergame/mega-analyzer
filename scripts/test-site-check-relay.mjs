import test from 'node:test';
import assert from 'node:assert/strict';
import {relayInspection} from '../web/site-check/local-relay.mjs';

test('missing service disables inspection without any outbound request',async()=>{
  let calls=0;const response=await relayInspection('site-inspect','https://target.example.com',undefined,{backend:'',fetcher:async()=>{calls++;throw Error('must not run');}});
  assert.equal(response.status,503);assert.equal((await response.json()).error,'remote_backend_required');assert.equal(calls,0);
});
test('only the fixed service receives the target, with no browser cookies or redirected fallback',async()=>{
  const calls=[];
  const response=await relayInspection('site-inspect','https://target.example.com/path',undefined,{backend:'https://backend.example.com',fetcher:async(url,options)=>{calls.push({url,options});return Response.json({version:3,input:'https://target.example.com/path'});}});
  assert.equal(response.status,200);assert.equal(calls.length,1);
  assert.equal(calls[0].url,'https://backend.example.com/.netlify/functions/site-inspect');
  assert.deepEqual(JSON.parse(calls[0].options.body),{url:'https://target.example.com/path'});
  assert.equal(calls[0].options.redirect,'error');assert.equal(calls[0].options.headers.cookie,undefined);
});
test('service failure never retries the target locally, including screenshots',async()=>{
  const calls=[];
  const response=await relayInspection('site-browser','https://target.example.com',undefined,{backend:'https://backend.example.com',fetcher:async(url)=>{calls.push(url);throw Error('network failure');}});
  assert.equal(response.status,502);assert.equal(calls.length,1);assert.ok(calls.every(url=>new URL(url).hostname==='backend.example.com'));
  assert.equal((await response.json()).error,'remote_backend_unavailable');
});
test('invalid targets and unexpected non-JSON replies are rejected',async()=>{
  let calls=0;
  const dependencies={backend:'https://backend.example.com',fetcher:async()=>{calls++;return new Response('<html>redirect</html>',{headers:{'content-type':'text/html'}});}};
  assert.equal((await relayInspection('site-inspect','http://127.0.0.1',undefined,dependencies)).status,400);assert.equal(calls,0);
  assert.equal((await relayInspection('site-inspect','https://target.example.com',undefined,dependencies)).status,502);assert.equal(calls,1);
});
