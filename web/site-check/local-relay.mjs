import {normalizeURL} from './functions/lib/inspect.mjs';

const json=(value,status=200)=>Response.json(value,{status,headers:{'cache-control':'no-store'}});

// The local process may contact only the configured inspection service.
// Target URLs stay in the request body. There is no local-inspection fallback.
export async function relayInspection(action,value,signal,{backend=process.env.SITE_CHECK_BACKEND_URL,fetcher=fetch}={}) {
  if(!['site-inspect','site-browser'].includes(action))return json({error:'invalid_request'},400);
  if(!backend)return json({error:'remote_backend_required'},503);
  let service,input;
  try{
    service=normalizeURL(backend);
    if(service.protocol!=='https:'||service.search||service.hash)throw Error('invalid_service');
    input=normalizeURL(value).href;
  }catch(error){return json({error:['invalid_url','blocked_address'].includes(error.message)?error.message:'remote_backend_required'},400);}
  service.pathname=service.pathname.replace(/\/+$/,'')+'/.netlify/functions/'+action;
  try{
    const response=await fetcher(service.href,{method:'POST',redirect:'error',headers:{'content-type':'application/json'},body:JSON.stringify({url:input}),signal:AbortSignal.any([signal||new AbortController().signal,AbortSignal.timeout(55000)])});
    if(!response.headers.get('content-type')?.includes('application/json'))return json({error:'remote_backend_unavailable'},502);
    const reader=response.body?.getReader();if(!reader)return json({error:'remote_backend_unavailable'},502);
    let bytes=0;const chunks=[];
    while(true){const {done,value:chunk}=await reader.read();if(done)break;bytes+=chunk.length;if(bytes>6*1024*1024){await reader.cancel();return json({error:'remote_backend_unavailable'},502);}chunks.push(Buffer.from(chunk));}
    const result=JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if(!response.ok)return json({error:result.error||'remote_backend_unavailable'},response.status);
    return json(result);
  }catch(error){return json({error:signal?.aborted?'request_timeout':'remote_backend_unavailable'},502);}
}
