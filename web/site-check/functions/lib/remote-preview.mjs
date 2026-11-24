import {normalizeURL,getJSON,requestURL} from './inspect.mjs';

const cache=new Map();
async function imageFromProvider(value,signal,request=requestURL) {
  let url=normalizeURL(value);
  if(!['image.thum.io','microlink.io'].some(host=>url.hostname===host||url.hostname.endsWith('.'+host)))throw Error('invalid_provider_image');
  for(let i=0;i<4;i++) {
    if(!['image.thum.io','microlink.io'].some(host=>url.hostname===host||url.hostname.endsWith('.'+host)))throw Error('invalid_provider_image');
    const response=await request(url.href,{signal,timeout:25000,maxBytes:4*1024*1024,truncate:false});
    if([301,302,303,307,308].includes(response.status)&&response.headers.location){url=normalizeURL(response.headers.location,url);continue;}
    const mime=String(response.headers['content-type']||'').split(';')[0];
    if(response.status!==200||!['image/png','image/jpeg','image/webp','image/gif'].includes(mime))throw Error('screenshot_unavailable');
    return 'data:'+mime+';base64,'+response.body.toString('base64');
  }
  throw Error('screenshot_unavailable');
}

// Preview providers load the target themselves. No target page or JavaScript is
// loaded on the local computer; only the provider API and its still image.
export async function remotePreview(value,signal,{json=getJSON,request=requestURL}={}) {
  const input=normalizeURL(value).href;
  const previous=cache.get(input);
  if(previous&&Date.now()-previous.time<10*60*1000)return {...previous.data,cached:true};
  let metadata=null,screenshot=null,provider=null;
  const errors=[];
  try {
    const query=new URL('https://api.microlink.io/');query.searchParams.set('url',input);query.searchParams.set('screenshot','true');query.searchParams.set('viewport.width','1440');query.searchParams.set('viewport.height','960');
    const {data}=await json(query.href,{signal,timeout:22000});
    if(data.status!=='success'||!data.data?.screenshot?.url)throw Error('preview_unavailable');
    metadata=data.data;screenshot=await imageFromProvider(metadata.screenshot.url,signal,request);provider='Microlink';
  } catch(error){errors.push(error.message);}
  if(!screenshot&&!signal?.aborted) {
    try {screenshot=await imageFromProvider('https://image.thum.io/get/width/1200/crop/960/noanimate/'+input,signal,request);provider='Thum.io';}
    catch(error){errors.push(error.message);}
  }
  if(!screenshot)throw Error('screenshot_unavailable');
  let finalURL=input;
  try{if(metadata?.url)finalURL=normalizeURL(metadata.url).href;}catch{}
  const result={checkedAt:new Date().toISOString(),input,finalURL,title:metadata?.title||null,text:metadata?.description||null,screenshot,provider,cached:false,
    activity:[],navigations:[],console:[],stop:'remote_screenshot',scope:{execution:'remote_provider',scriptsExecuted:true,networkLogAvailable:false,viewport:{width:1440,height:960}},warnings:errors.length?['provider_fallback']:[]};
  if(cache.size>=20)cache.delete(cache.keys().next().value);cache.set(input,{time:Date.now(),data:result});return result;
}
