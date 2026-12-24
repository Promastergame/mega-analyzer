import http from 'node:http';
import https from 'node:https';
import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { domainToUnicode } from 'node:url';
import { parse as parseDomain } from 'tldts';
import { parse as parseHTML } from 'parse5';

const blocked = new BlockList();
for (const [address, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) blocked.addSubnet(address, prefix, 'ipv4');
const globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
blocked.addSubnet('2001::', 23, 'ipv6');
blocked.addSubnet('2001:db8::', 32, 'ipv6');
blocked.addSubnet('2002::', 16, 'ipv6');
blocked.addSubnet('3fff::', 20, 'ipv6');

export function publicIP(address) {
  const family = isIP(address);
  if (family === 4) return !blocked.check(address, 'ipv4');
  return family === 6 && globalV6.check(address, 'ipv6') && !blocked.check(address, 'ipv6');
}

export function normalizeURL(value, base) {
  if (typeof value !== 'string' || !value.trim() || value.length > 2048) throw Error('invalid_url');
  const raw = value.trim();
  let url;
  try { url = new URL(base || /^[a-z][a-z\d+.-]*:/i.test(raw) ? raw : 'https://' + raw, base); }
  catch { throw Error('invalid_url'); }
  if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || (url.port && !['80', '443'].includes(url.port))) throw Error('invalid_url');
  url.hash = '';
  const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (host !== url.hostname && !isIP(host)) url.hostname = host;
  if (isIP(host)) { if (!publicIP(host)) throw Error('blocked_address'); }
  else if (!host.includes('.') || /(?:^|\.)(?:localhost|local|internal|lan|home|test|invalid|example|onion)$/.test(host)) throw Error('blocked_address');
  return url;
}

export async function publicAddresses(host, resolver = lookup, {signal, timeout = 5000} = {}) {
  if (isIP(host)) { if (!publicIP(host)) throw Error('blocked_address'); return [{address: host, family: isIP(host)}]; }
  if (signal?.aborted) throw Error('request_timeout');
  let timer, onAbort;
  const addresses = await Promise.race([resolver(host, {all: true, verbatim: true}), new Promise((_, reject) => {
    timer = setTimeout(() => reject(Error('dns_unavailable')), timeout);
    onAbort = () => reject(Error('request_timeout')); signal?.addEventListener('abort', onAbort, {once: true});
  })]).finally(() => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); });
  if (!addresses.length) throw Error('dns_unavailable');
  if (addresses.some(row => !publicIP(row.address))) throw Error('blocked_address');
  return addresses;
}

// Validate every hop and pin the socket to the validated DNS answer. No cookies,
// credentials, target scripts, subresources or user-supplied headers are used.
export async function requestURL(value, {signal, timeout = 7000, maxBytes = 2 * 1024 * 1024, truncate = true,consumeBytes} = {}) {
  const url = normalizeURL(String(value));
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const started = Date.now();
  const addresses = await publicAddresses(host, lookup, {signal, timeout: Math.min(5000, timeout)});
  const remaining = timeout - (Date.now() - started);
  if (remaining <= 0 || signal?.aborted) throw Error('request_timeout');
  const address = addresses.find(row => row.family === 4) || addresses[0];
  return new Promise((done, fail) => {
    let settled = false, certificate = null;
    const finish = (error, result) => { if (settled) return; settled = true; clearTimeout(timer); error ? fail(error) : done(result); };
    const req = (url.protocol === 'https:' ? https : http).request(url, {
      method: 'GET', agent: false, signal,
      headers: {'User-Agent': 'MegaAnalyzer-SiteCheck/1.0', 'Accept': '*/*', 'Accept-Encoding': 'identity'},
      lookup: (_host, opts, callback) => opts.all ? callback(null, [address]) : callback(null, address.address, address.family),
    }, res => {
      const chunks = []; let bytes = 0;
      const result = truncated => ({status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks), truncated, ip: address.address, certificate});
      res.on('data', chunk => {
        if(consumeBytes&&!consumeBytes(chunk.length)){finish(Error('transfer_limit'));res.destroy();return;}
        const remaining = maxBytes - bytes;
        if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
        bytes += chunk.length;
        if (bytes > maxBytes) { finish(truncate ? null : Error('response_too_large'), result(true)); res.destroy(); }
      });
      res.on('end', () => finish(null, result(false)));
      res.on('error', error => finish(error));
    });
    const timer = setTimeout(() => req.destroy(Error('request_timeout')), remaining);
    req.on('socket', socket => socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate();
      if (cert && Object.keys(cert).length) certificate = {subject:cert.subject?.CN||null,issuer:cert.issuer?.O||cert.issuer?.CN||null,validFrom:cert.valid_from,validTo:cert.valid_to,fingerprint256:cert.fingerprint256,subjectAltNames:cert.subjectaltname,protocol:socket.getProtocol(),authorized:socket.authorized};
    }));
    req.on('error', error => finish(error));
    req.end();
  });
}

export async function getJSON(value, options = {}) {
  let url = normalizeURL(String(value));
  for (let i = 0; i < 5; i++) {
    const response = await requestURL(url, {...options, maxBytes: 2 * 1024 * 1024, truncate: false});
    if ([301, 302, 303, 307, 308].includes(response.status) && response.headers.location) { url = normalizeURL(response.headers.location, url); continue; }
    if (response.status < 200 || response.status >= 300) throw Error('source_http_' + response.status);
    return {data: JSON.parse(response.body.toString('utf8')), source: url.href};
  }
  throw Error('redirect_limit');
}

export function refreshTarget(value) {
  const match = String(value || '').match(/^\s*(\d+(?:\.\d+)?)\s*;\s*url\s*=\s*([\s\S]+)$/i);
  return match ? {url: match[2].trim().replace(/^(['"])([\s\S]*)\1$/, '$2'), delay: Number(match[1])} : null;
}

export function htmlInfo(html) {
  const doc = parseHTML(html), result = {title: '', description: '', refresh: null, scriptCandidates: [], text: '',resources:[],base:null};
  const plain = node => node.nodeName === '#text' ? node.value : (node.childNodes || []).map(plain).join(' ');
  const text = [];
  function walk(node, excluded = false) {
    const attrs = Object.fromEntries((node.attrs || []).map(a => [a.name, a.value]));
    if(node.tagName==='base'&&!result.base&&attrs.href)result.base=attrs.href;
    const asset=(value,type)=>{if(value&&result.resources.length<96&&!/^(data|blob|javascript):/i.test(value))result.resources.push({url:value,type});};
    if(node.tagName==='script'&&attrs.src)asset(attrs.src,'script');
    if(node.tagName==='link'&&attrs.href){
      const rel=(attrs.rel||'').toLowerCase().split(/\s+/);
      if(rel.includes('stylesheet'))asset(attrs.href,'stylesheet');
      else if(rel.includes('modulepreload')||rel.includes('preload'))asset(attrs.href,attrs.as==='style'?'stylesheet':attrs.as||'script');
      else if(rel.includes('icon'))asset(attrs.href,'image');
    }
    if(node.tagName==='img')asset(attrs.src||(attrs.srcset||'').split(',')[0]?.trim().split(/\s+/)[0],'image');
    if(node.tagName==='iframe'&&attrs.src)asset(attrs.src,'frame');
    if (node.tagName === 'title' && node.namespaceURI === 'http://www.w3.org/1999/xhtml' && !result.title) result.title = plain(node).trim().slice(0, 250);
    if (node.tagName === 'meta') {
      if ((attrs.name || '').toLowerCase() === 'description') result.description = (attrs.content || '').slice(0, 800);
      if ((attrs['http-equiv'] || '').toLowerCase() === 'refresh' && !result.refresh) result.refresh = refreshTarget(attrs.content);
    }
    if (node.tagName === 'script' && !attrs.src) {
      const script = plain(node);
      const patterns = [/\b(?:window\.|document\.)?location(?:\.href)?\s*=\s*(["'])([^"'\r\n\\]+)\1/g, /\b(?:window\.|document\.)?location\.(?:replace|assign)\(\s*(["'])([^"'\r\n\\]+)\1\s*\)/g];
      for (const pattern of patterns) for (const match of script.matchAll(pattern)) if (result.scriptCandidates.length < 8) result.scriptCandidates.push(match[2]);
    }
    const skip = excluded || ['head', 'script', 'style', 'noscript', 'template'].includes(node.tagName) || 'hidden' in attrs;
    if (!skip && node.nodeName === '#text' && text.length < 5000) text.push(node.value);
    for (const child of node.childNodes || []) walk(child, skip);
  }
  walk(doc);
  result.text = text.join(' ').replace(/\s+/g, ' ').trim().slice(0, 2400);
  return result;
}

const errorCode = error => /^(blocked_address|invalid_url|redirect_limit|request_timeout|response_too_large|dns_unavailable|source_http_\d+)$/.test(error.message) ? error.message : 'source_unavailable';

export async function traceURL(value, {signal, request = requestURL, deadline = 30000} = {}) {
  let url = normalizeURL(value), stop = 'complete', page = null;
  const hops = [], visited = new Set(), started = Date.now();
  for (let i = 0; i < 20; i++) {
    if (visited.has(url.href)) { stop = 'redirect_loop'; break; }
    if (Date.now() - started >= deadline) { stop = 'time_limit'; break; }
    visited.add(url.href);
    const row = {url: url.href, status: null, type: 'response', next: null};
    hops.push(row);
    try {
      const since = Date.now(), response = await request(url.href, {signal, timeout: Math.min(7000, Math.max(1, deadline - (Date.now() - started)))});
      page = null;
      Object.assign(row, {status: response.status, ip: response.ip, ms: Date.now() - since, truncated: response.truncated,certificate:response.certificate,
        headers:Object.fromEntries(['content-type','server','location','refresh','strict-transport-security','content-security-policy','x-frame-options','x-content-type-options','referrer-policy'].filter(key=>response.headers[key]).map(key=>[key,response.headers[key]]))});
      let next = null;
      if ([301, 302, 303, 307, 308].includes(response.status) && response.headers.location) { next = {url: response.headers.location}; row.type = 'http'; }
      else if (response.status >= 200 && response.status < 400) {
        next = refreshTarget(response.headers.refresh);
        if (next) row.type = 'refresh_header';
        if (/text\/html|application\/xhtml\+xml/i.test(response.headers['content-type'] || '')) {
          const info = htmlInfo(response.body.toString('utf8'));
          row.title = info.title;
          page = {url: url.href, ...info, truncated: response.truncated, server: response.headers.server || null,
            headers: Object.fromEntries(['content-type', 'strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy'].filter(key => response.headers[key]).map(key => [key, response.headers[key]]))};
          delete page.refresh;
          page.scriptCandidates = [...new Set(info.scriptCandidates)].map(target => { try { return normalizeURL(target, url).href; } catch { return null; } }).filter(Boolean);
          if (!next && info.refresh) { next = info.refresh; row.type = 'meta_refresh'; }
        }
      }
      if (!next) { if (response.status >= 400) stop = 'http_error'; break; }
      row.delay = next.delay || 0;
      // Preserve the attempted destination even if validation blocks it.
      try { row.next = new URL(next.url, url).href; } catch { row.next = String(next.url).slice(0, 2048); }
      url = normalizeURL(next.url, url);
      if (i === 19) stop = 'redirect_limit';
    } catch (error) { row.error = errorCode(error); stop = row.error; break; }
  }
  return {hops, finalURL: hops.at(-1)?.url || url.href, stop, page};
}

export async function pageRequests(trace,{signal,request=requestURL,deadline=9000,maxResources=24}={}) {
  const rows=trace.hops.map(row=>({url:row.url,method:'GET',type:'document',status:row.status,ip:row.ip,ms:row.ms,blocked:row.error||null,next:row.next||null}));
  const started=Date.now(),page=trace.page;
  if(!page)return {rows,scope:{scriptsExecuted:false,resourcesFound:0,resourcesChecked:0,capped:false}};
  let base=page.url;
  try{if(page.base)base=normalizeURL(page.base,page.url).href;}catch{}
  const unique=new Map();
  for(const asset of page.resources||[]){
    let url;try{url=new URL(asset.url,base).href;}catch{continue;}
    if(!unique.has(url))unique.set(url,{...asset,url});
  }
  const targets=[...unique.values()].slice(0,maxResources);let cursor=0,checked=0;
  async function worker(){
    while(cursor<targets.length&&!signal?.aborted&&Date.now()-started<deadline){
      const target=targets[cursor++];checked++;
      let url=target.url;const visited=new Set();
      for(let hop=0;hop<4&&!signal?.aborted&&Date.now()-started<deadline;hop++){
        if(visited.has(url))break;visited.add(url);
        const row={url,method:'GET',type:target.type,status:null,startedMs:Date.now()-started};rows.push(row);
        try{
          normalizeURL(url);
          const since=Date.now(),response=await request(url,{signal,timeout:Math.min(4500,deadline-(Date.now()-started)),maxBytes:128*1024,truncate:true});
          Object.assign(row,{status:response.status,ip:response.ip,ms:Date.now()-since,bytes:response.body.length,truncated:response.truncated});
          if([301,302,303,307,308].includes(response.status)&&response.headers.location){
            row.next=new URL(response.headers.location,url).href;url=row.next;
          }else break;
        }catch(error){row.blocked=errorCode(error);break;}
      }
    }
  }
  await Promise.all(Array.from({length:Math.min(4,targets.length)},()=>worker()));
  return {rows,scope:{scriptsExecuted:false,resourcesFound:unique.size,resourcesChecked:checked,capped:checked<unique.size}};
}

export async function domainInfo(host, options = {}) {
  const domain = parseDomain(host, {allowPrivateDomains: false}).domain;
  if (!domain) return {domain: null, unavailable: 'no_registered_domain'};
  try {
    const {data, source} = await getJSON('https://rdap.org/domain/' + encodeURIComponent(domain), options);
    const findEvent = names => (data.events || []).find(e => names.includes(e.eventAction))?.eventDate || null;
    const registrars = (data.entities || []).filter(e => e.roles?.includes('registrar'));
    const registrar = registrars.flatMap(e => (e.vcardArray?.[1] || []).filter(item => item[0] === 'fn').map(item => item[3])).join(', ') || null;
    return {domain, source, registered: findEvent(['registration']), updated: findEvent(['last changed', 'last update of RDAP database']),
      expires: findEvent(['expiration']), registrar, status: data.status || [], nameservers: (data.nameservers || []).map(ns => ns.ldhName || ns.unicodeName).filter(Boolean),
      dnssec: data.secureDNS?.delegationSigned ?? null, notices: (data.notices || []).map(n => (n.description || []).join(' ')).filter(Boolean).slice(0, 4)};
  } catch (error) { return {domain, unavailable: errorCode(error), source: 'https://rdap.org/domain/' + encodeURIComponent(domain)}; }
}

export async function dnsInfo(host, signal) {
  const types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT'];
  const results = await Promise.all(types.map(async type => {
    try {
      const {data} = await getJSON('https://dns.google/resolve?name=' + encodeURIComponent(host) + '&type=' + type, {signal, timeout: 6000});
      return {type, status: data.Status, answers: (data.Answer || []).map(row => ({type: row.type, value: row.data, ttl: row.TTL}))};
    } catch (error) { return {type, unavailable: errorCode(error), answers: []}; }
  }));
  return {host, source: 'https://dns.google/', records: results};
}

async function networkInfo(ip,signal) {
  if(!ip||!publicIP(ip))return null;
  try {
    const {data,source}=await getJSON('https://stat.ripe.net/data/prefix-overview/data.json?resource='+encodeURIComponent(ip),{signal,timeout:6000});
    const resource=data.data?.resource;
    return {ip,source,prefix:data.data?.prefix||(typeof resource==='string'&&resource.includes('/')?resource:null),asns:data.data?.asns||[],announced:data.data?.announced??null};
  } catch(error){return {ip,unavailable:errorCode(error)};}
}

export async function inspectSite(value, signal) {
  const url = normalizeURL(value), host = url.hostname.replace(/^\[|\]$/g, '');
  const [trace, domain, dns] = await Promise.all([traceURL(url.href, {signal}), domainInfo(host, {signal, timeout: 6500}), dnsInfo(host, signal)]);
  const hosts = [...new Set(trace.hops.map(row => new URL(row.url).hostname))];
  const finalHost = new URL(trace.finalURL).hostname;
  const [finalDomain,network,requests]=await Promise.all([parseDomain(finalHost).domain!==domain.domain?domainInfo(finalHost,{signal,timeout:5000}):Promise.resolve(null),networkInfo(trace.hops.at(-1)?.ip,signal),pageRequests(trace,{signal})]);
  const registeredDomains=[...new Set(hosts.map(name=>parseDomain(name).domain).filter(Boolean))];
  return {version:3, checkedAt:new Date().toISOString(),input:url.href,host,unicodeHost:domainToUnicode(host),domain,finalDomain,dns,trace,hosts,network,requests:requests.rows,requestScope:requests.scope,
    certificate:trace.hops.at(-1)?.certificate||null,
    scope:{execution:'server',scriptsExecuted:false,redirectLimit:20,bodyLimit:2*1024*1024},
    observations:[url.protocol==='http:'&&'unencrypted_input',registeredDomains.length>1&&'cross_domain_redirect',trace.hops.some(row=>row.next?.startsWith('http:')&&row.url.startsWith('https:'))&&'https_downgrade',trace.page?.scriptCandidates.length&&'javascript_candidates',trace.hops.some(row=>row.truncated)&&'body_truncated',domain.registered&&Date.now()-new Date(domain.registered)<30*86400000&&'recent_domain'].filter(Boolean)};
}
