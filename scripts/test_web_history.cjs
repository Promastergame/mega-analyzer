// Production bridge with controllable analysis/export workers and URL lifetimes.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function harness(){
 const workers=[],events=[],urls=new Set(),revoked=new Set(),blobs=new Map(),listeners={};let nextURL=0,heldBlob,observe,anchors=[];
 class LocalURL extends URL {
  static createObjectURL(blob){const value='blob:test-'+(++nextURL);urls.add(value);blobs.set(value,blob);return value;}
  static revokeObjectURL(value){assert.ok(urls.delete(value),'revoke an owned URL exactly once');revoked.add(value);}
 }
 class LocalResponse extends Response {async blob(){if(heldBlob)await heldBlob.promise;return super.blob();}}
 class Worker {
  constructor(url){this.url=url;workers.push(this);}
  terminate(){this.dead=true;}
  postMessage(data){this.data=data;}
  done(files=[]){this.onmessage?.({data:{type:'done',code:0,files}});}
 }
 const scope={console,crypto:crypto.webcrypto,URL:LocalURL,Response:LocalResponse,Blob,File,FormData,Worker,EventTarget,Event,MessageEvent,DOMException,CustomEvent,TextEncoder,setTimeout,clearTimeout,queueMicrotask,
  WebAssembly:{compileStreaming:async()=>({})},location:{origin:'https://example.test',href:'https://example.test/'},
  document:{documentElement:{},querySelectorAll:()=>anchors,addEventListener:(name,fn)=>{listeners[name]=fn;}},MutationObserver:class{constructor(fn){observe=fn;}observe(){}},dispatchEvent:event=>events.push(event),fetch:async()=>new Response('wasm'),EventSource:class{}};
 scope.window=scope;vm.runInNewContext(fs.readFileSync('web/wasm/bridge.js','utf8'),scope);
 async function scan(blob=new Blob(['{}']),files){
  const form=new FormData();form.set('file',new File(['input'],'input.apk'));form.set('flags','["-skip-gnn"]');form.set('timeout','0');form.set('workers','1');
  const response=await scope.fetch('/api/scan',{method:'POST',body:form});assert.equal(response.status,200);
  const info=await response.json(),job=scope.MegaWasm.jobs.get(info.id);job.worker.done(files||[{path:'analysis.json',bytes:blob},{path:'REPORT.html',bytes:new Blob(['<html>report</html>'])}]);await tick();return job;
 }
 function anchor(href){return {href:new URL(href,scope.location.href).href,dataset:{},download:'',hasAttribute:()=>false,getAttribute:()=>null,click(){this.clicked=true;}};}
 async function open(a){await listeners.click({target:{closest:()=>a},preventDefault(){}});}
 return {scope,workers,events,urls,revoked,blobs,scan,anchor,open,mutate(items){anchors=items;observe();},holdBlob(){heldBlob=Promise.withResolvers();return ()=>{const hold=heldBlob;heldBlob=null;hold.resolve();};}};
}
(async()=>{
 let h=harness(),first=await h.scan();
 const report=h.anchor('/api/report/'+first.id);await h.open(report);assert.equal(h.urls.size,2,'raw HTML and sandbox wrapper URLs');
 const wrapper=[...h.blobs.values()].find(blob=>blob.type==='text/html');assert.match(await wrapper.text(),/<iframe sandbox="allow-scripts allow-downloads allow-modals" src="blob:test-1"><\/iframe>/,'report frame keeps scripts, downloads and print, never the analyzer origin');
 const log=h.anchor('/api/workspace/file?path='+encodeURIComponent(first.path+'/scan.log'));await h.open(log);assert.equal(h.urls.size,3);
 const stream=new h.scope.EventSource('/api/events/'+first.id);await tick();
 await h.scope.fetch('/api/workspace/mkdir',{method:'POST',body:JSON.stringify({path:'Saved'})});
 for(let i=0;i<10;i++)await h.scan();
 assert.equal(h.scope.MegaWasm.jobs.size,10);assert.equal(first.disposed,true);assert.equal(first.files.size,0);assert.equal(first.resources.size,0);assert.equal(first.urls.size,0);assert.equal(first.lines.length,0);assert.equal(first.worker,null);assert.equal(h.urls.size,0);assert.equal(h.revoked.size,3);assert.equal(stream.readyState,2);assert.equal(stream.job,null);
 assert.equal((await h.scope.fetch('/api/result/'+first.id)).status,404);assert.equal((await h.scope.fetch('/api/workspace/list?path='+encodeURIComponent(first.path))).status,404);
 const root=await (await h.scope.fetch('/api/workspace/list')).json();assert.ok(root.entries.some(entry=>entry.path==='Saved'));assert.ok(h.events.some(e=>e.detail.removed[0]?.id===first.id));
 // A single oversized result survives. Older completed results do not.
 h=harness();const mib=new Blob([new Uint8Array(1024*1024)]),large=new Blob(Array(257).fill(mib));
 const old=await h.scan(),latest=await h.scan(large);assert.equal(old.disposed,true);assert.equal(h.scope.MegaWasm.jobs.size,1);assert.ok(h.scope.MegaWasm.jobs.has(latest.id));assert.ok(h.events.at(-1).detail.oversized);
 // Export data counts too; an old result may be evicted as its ZIP completes.
 h=harness();const sixty=new Blob(Array(60).fill(mib)),a=await h.scan(sixty);await h.scan(sixty);await h.scan(sixty);await h.scan(sixty);
 const exporting=h.scope.fetch('/api/artifacts/'+a.id+'/archive.zip');await tick();const zipWorker=h.workers.at(-1);assert.match(zipWorker.url,/wasm-zip-worker/);
 zipWorker.onmessage({data:{blob:sixty}});assert.equal((await exporting).status,404);assert.ok(zipWorker.dead);assert.equal(a.archive,null);
 // Eviction during export cancels the worker and rejects all shared waiters.
 h=harness();const pendingJob=await h.scan();const pending1=h.scope.fetch('/api/artifacts/'+pendingJob.id+'/archive.zip'),pending2=h.scope.fetch('/api/artifacts/'+pendingJob.id+'/archive.zip');await tick();const pendingWorker=h.workers.at(-1),lateMessage=pendingWorker.onmessage;
 for(let i=0;i<10;i++)await h.scan();assert.equal((await pending1).status,404);assert.equal((await pending2).status,404);assert.ok(pendingWorker.dead);assert.equal(pendingWorker.onmessage,null);lateMessage({data:{blob:new Blob(['late'])}});assert.equal(pendingJob.archive,null);
 // A delayed response must not resurrect URLs/caches after deletion.
 h=harness();const delayed=await h.scan(),release=h.holdBlob(),link=h.anchor('/api/report/'+delayed.id),opening=h.open(link);await tick();
 for(let i=0;i<10;i++)await h.scan();release();await opening;assert.equal(h.urls.size,0);assert.equal(delayed.resources.size,0);assert.equal(link.clicked,undefined);
 // Successful ZIPs are cached; errors are retryable and release the worker.
 h=harness();const keep=await h.scan(),request=h.scope.fetch('/api/artifacts/'+keep.id+'/archive.zip');await tick();const exporter=h.workers.at(-1);exporter.onmessage({data:{blob:new Blob(['zip'])}});assert.equal(await (await request).text(),'zip');const count=h.workers.length;assert.equal(await (await h.scope.fetch('/api/artifacts/'+keep.id+'/archive.zip')).text(),'zip');assert.equal(h.workers.length,count);assert.ok(exporter.dead);
 const retryJob=await h.scan(),failed=h.scope.fetch('/api/artifacts/'+retryJob.id+'/archive.zip');await tick();h.workers.at(-1).onerror({message:'read failed'});assert.equal((await failed).status,500);
 const retry=h.scope.fetch('/api/artifacts/'+retryJob.id+'/archive.zip');await tick();h.workers.at(-1).onmessage({data:{blob:new Blob(['retry'])}});assert.equal(await (await retry).text(),'retry');
 // Rendering a ZIP link must not eagerly create an archive or a worker.
 const workersBefore=h.workers.length;h.mutate([h.anchor('/api/artifacts/'+retryJob.id+'/archive.zip')]);await tick();assert.equal(h.workers.length,workersBefore);
 // Active scans survive pruning and do not count toward the completed cap.
 h=harness();const retired=await h.scan();for(let i=0;i<9;i++)await h.scan();
 const form=new FormData();form.set('file',new File(['input'],'active.apk'));form.set('workers','1');form.set('timeout','0');form.set('flags','["-skip-gnn"]');
 const info=await (await h.scope.fetch('/api/scan',{method:'POST',body:form})).json(),active=h.scope.MegaWasm.jobs.get(info.id);await tick();
 assert.equal(h.scope.MegaWasm.jobs.size,11);assert.equal(active.done,false);assert.equal(retired.disposed,undefined);
 active.worker.done([{path:'analysis.json',bytes:new Blob(['{}'])}]);assert.equal(h.scope.MegaWasm.jobs.size,10);assert.equal(retired.disposed,true);assert.ok(h.scope.MegaWasm.jobs.has(active.id));
 console.log('PASS: bounded history/bytes, latest oversize warning, workspace removal, URL revocation, export cache/cancellation and delayed-link race.');
})().catch(error=>{console.error(error);process.exitCode=1;});
