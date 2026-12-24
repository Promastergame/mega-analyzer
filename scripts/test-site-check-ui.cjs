const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const {createDOM}=require('./ui-test-dom.cjs');
const asset=name=>fs.readFileSync(path.join(__dirname,'../pkg/cmd/analyzer/web/assets',name),'utf8');
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function harness(){
  const html=asset('index.html'),{document,ids,Element}=createDOM(html),pending=[],downloads=[],blobs=new Map();
  // Hydrate attributes from the real markup, including tab roles and labels.
  for(const match of html.matchAll(/<([\w-]+)\b([^>]*)>/g)){
    const id=/\bid="([^"]+)"/.exec(match[2])?.[1];
    const element=id?ids[id]:new Element(match[1]);
    if(!element)continue;
    for(const attribute of match[2].matchAll(/([\w-]+)="([^"]*)"/g)){
      const [,key,value]=attribute;element.setAttribute(key,value);
      if(key.startsWith('data-'))element.dataset[key.slice(5).replace(/-([a-z])/g,(_,c)=>c.toUpperCase())]=value;
    }
    if(!id&&Object.keys(element.dataset).some(key=>key.startsWith('sc')))document.body.appendChild(element);
  }
  // The requests panel creates its search and table on each render.
  Object.defineProperty(ids.scActivity,'innerHTML',{get(){return this._html||'';},set(value){
    this._html=value;this.children=[];
    for(const match of value.matchAll(/<([\w-]+)[^>]*\bid="([^"]+)"[^>]*>/g)){const element=new Element(match[1]);element.id=match[2];ids[element.id]=element;this.appendChild(element);}
  }});
  const create=document.createElement;document.createElement=tag=>{const element=create(tag);element.click=()=>downloads.push({href:element.href,name:element.download});return element;};
  class TestURL extends URL { static createObjectURL(blob){const name='blob:fixture-'+blobs.size;blobs.set(name,blob);return name;} static revokeObjectURL(){} }
  const context={document,window:{uiLang:'en'},navigator:{clipboard:{writeText:async()=>{}}},URL:TestURL,Blob,AbortController,Date,setTimeout:()=>1,
    fetch:(url,options)=>new Promise((resolve,reject)=>pending.push({url,options,resolve,reject}))};
  vm.createContext(context);vm.runInContext(asset('site-check.js'),context);
  const click=id=>ids[id].dispatchEvent({type:'click'});
  const submit=url=>{ids.scURL.value=url;ids.scForm.dispatchEvent({type:'submit'});return pending.at(-1);};
  const answer=async(request,data,status=200)=>{request.resolve({status,ok:status>=200&&status<300,headers:new Headers({'content-type':'application/json'}),json:async()=>data});await tick();};
  return {document,ids,context,pending,downloads,blobs,click,submit,answer};
}
function report(host='example.com'){
  const url='https://'+host+'/';
  return {version:3,input:url,host,checkedAt:'2026-11-23T00:00:00Z',domain:{domain:host,registered:'2020-01-01'},dns:{host,records:[],source:'https://dns.google/'},
    trace:{finalURL:url,stop:'complete',hops:[{url,status:200,type:'response',ip:'1.1.1.1'}],page:{url,title:'Fixture <script>',text:'Text'}},requests:[],observations:[]};
}
test('embedded UI route resolves to the inspector and loads its assets',()=>{
  const app=asset('app.js'),context={location:{pathname:'/site-check/'},window:{addEventListener(){}}};
  vm.createContext(context);vm.runInContext(app.slice(app.indexOf('var TOOL_SLUG='),app.indexOf('// ── Presentation only:')),context);
  assert.equal(context.toolFromPath(),'site-check');assert.match(asset('index.html'),/src="\/static\/site-check\.js" defer/);
  assert.match(asset('index.html'),/href="\/static\/site-check\.css"/);
});
test('404 and missing backend errors become actionable UI messages',async()=>{
  const h=harness();await h.answer(h.submit('example.com'),{error:'not_found'},404);
  assert.match(h.ids.scMessageText.textContent,/no URL inspection endpoint/);assert.equal(h.ids.scSubmit.disabled,false);
  await h.answer(h.submit('example.com'),{error:'remote_backend_required'},503);
  assert.match(h.ids.scMessageText.textContent,/external inspection service is required/);
  assert.equal(h.ids.scResults.hidden,true);assert.equal(h.ids.scForm.attributes['aria-busy'],'false');
});
test('cancel, rerun and clear reject obsolete responses even when fetch ignores abort',async()=>{
  const h=harness(),old=h.submit('old.example.com');assert.equal(h.ids.scForm.attributes['aria-busy'],'true');
  h.click('scCancel');assert.equal(old.options.signal.aborted,true);
  const current=h.submit('new.example.com');await h.answer(current,report('new.example.com'));
  await h.answer(old,report('old.example.com'));assert.equal(h.ids.scHost.textContent,'new.example.com');
  assert.equal(h.ids.scSubmit.disabled,false);assert.equal(h.ids.scResults.hidden,false);
  h.click('scBrowse');const browser=h.pending.at(-1);assert.equal(browser.url,'/.netlify/functions/site-browser');
  h.click('scClear');assert.equal(browser.options.signal.aborted,true);assert.equal(h.ids.scResults.hidden,true);assert.equal(h.ids.scURL.value,'');assert.equal(h.ids.scURL.focused,true);
  await h.answer(browser,{screenshot:'data:image/png;base64,YQ==',title:'Old preview'});assert.equal(h.ids.scResults.hidden,true);assert.equal(h.ids.scImageDialog.open,undefined);
});
test('tabs support mouse, arrows, Home and End with one focusable selected tab',async()=>{
  const h=harness();await h.answer(h.submit('example.com'),report());
  const selected=name=>{for(const value of ['Overview','DNS','Security','Activity']){const tab=h.ids['scTab'+value];assert.equal(tab.attributes['aria-selected'],String(value===name));assert.equal(tab.tabIndex,value===name?0:-1);assert.equal(h.ids['sc'+value].hidden,value!==name);}};
  h.click('scTabDNS');selected('DNS');
  h.ids.scTabDNS.dispatchEvent({type:'keydown',key:'ArrowRight'});selected('Security');assert.equal(h.ids.scTabSecurity.focused,true);
  h.ids.scTabSecurity.dispatchEvent({type:'keydown',key:'End'});selected('Activity');
  h.ids.scTabActivity.dispatchEvent({type:'keydown',key:'ArrowRight'});selected('Overview');
  h.ids.scTabOverview.dispatchEvent({type:'keydown',key:'ArrowLeft'});selected('Activity');
  h.ids.scTabActivity.dispatchEvent({type:'keydown',key:'Home'});selected('Overview');
});
test('screenshot dialog and exports preserve evidence and escape untrusted text',async()=>{
  const h=harness(),data=report();data.host='example.com<script>';await h.answer(h.submit('example.com'),data);
  h.click('scBrowse');await h.answer(h.pending.at(-1),{input:data.input,finalURL:data.input,checkedAt:data.checkedAt,title:'Preview',provider:'Fixture',screenshot:'data:image/png;base64,YQ==',activity:[]});
  h.click('scExpand');assert.equal(h.ids.scImageDialog.open,true);h.click('scImageClose');assert.equal(h.ids.scImageDialog.open,false);
  h.click('scExport');h.click('scExportHTML');assert.equal(h.downloads.length,2);
  const json=JSON.parse(await h.blobs.get(h.downloads[0].href).text());assert.equal(json.input,data.input);assert.equal(json.preview.provider,'Fixture');assert.equal(json.preview.screenshot,undefined);
  const html=await h.blobs.get(h.downloads[1].href).text();assert.match(html,/example.com&lt;script&gt;/);assert.doesNotMatch(html,/<script>/);assert.match(html,/data:image\/png;base64,YQ==/);
  assert.match(h.downloads[0].name,/^site-example.com_script_\.json$/);
  h.click('scClear');h.click('scExport');assert.equal(h.downloads.length,2);
});
