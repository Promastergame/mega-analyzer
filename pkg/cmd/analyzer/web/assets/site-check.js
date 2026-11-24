(() => {
  'use strict';
  const $=id=>document.getElementById(id), endpoint='/.netlify/functions/';
  let report=null,preview=null,controller=null,generation=0,busy=false,messageKey='',requestQuery='';
  const words={
    urlLabel:['Website address','Адрес сайта'],check:['Inspect website','Проверить сайт'],cancel:['Cancel','Отмена'],clear:['Clear','Очистить'],
    privacy:['Website inspection runs on an external server','Проверка сайта выполняется на внешнем сервере'],
    introTitle:['A dossier for any public link','Досье на публичную ссылку'],introText:['Find the domain behind it, follow its redirects and see a screenshot before opening the page.','Узнай, кому принадлежит домен, куда ведёт ссылка и как выглядит страница до её открытия.'],
    domain:['Domain','Домен'],domainIntro:['Registration, registrar and DNS','Регистрация, регистратор и DNS'],route:['Link route','Маршрут ссылки'],routeIntro:['Every observed HTTP and HTML hop','Все полученные переходы HTTP и HTML'],preview:['Page preview','Снимок страницы'],previewIntro:['Remote screenshot without local page execution','Внешний снимок без локального запуска страницы'],
    saveReport:['Save report','Сохранить отчёт'],copy:['Copy address','Копировать адрес'],copied:['Address copied','Адрес скопирован'],copyUnavailable:['Your browser could not copy the address','Браузер не смог скопировать адрес'],overview:['Overview','Обзор'],dns:['DNS','DNS'],connection:['TLS & headers','TLS и заголовки'],requests:['Requests','Запросы'],sections:['Report sections','Разделы отчёта'],
    remoteImage:['An image from an external service','Изображение от внешнего сервиса'],browse:['Capture screenshot','Сделать снимок'],previewEmpty:['Capture the page without launching it on this computer','Снимок без запуска страницы на этом компьютере'],expand:['Enlarge screenshot','Увеличить снимок'],downloadShot:['Download screenshot','Скачать снимок'],close:['Close','Закрыть'],
    registryRecords:['Public registry records','Открытые данные реестра'],checkDetails:['Inspection details','Подробности проверки'],
    checking:['Collecting domain records, DNS and page requests','Собираю данные домена, DNS и запросы страницы'],browsing:['The external service is rendering the page and creating an image','Внешний сервис открывает страницу и создаёт изображение'],canceled:['Request canceled','Запрос отменён'],partial:['The report is partial: the final page could not be reached','Отчёт неполный: конечная страница не ответила'],
    unknown:['Not returned','Не получено'],registered:['Registered','Регистрация'],redirects:['Redirects','Переходы'],hosting:['Network','Сеть'],registryDate:['Domain registry date','Дата из реестра доменов'],checked:['Retrieved','Получено'],
    registrar:['Registrar','Регистратор'],updated:['Updated','Обновлён'],expires:['Expires','Истекает'],nameservers:['Nameservers','Серверы имён'],status:['Registry status','Статус реестра'],source:['Source','Источник'],age:['Domain age','Возраст домена'],days:['days','дней'],destinationDomain:['Destination domain','Домен назначения'],domainMissing:['The registry did not return this domain. Follow the source link to inspect it directly.','Реестр не вернул данные домена. Их можно проверить по ссылке на источник.'],signed:['Signed','Подписан'],notSigned:['Not signed','Не подписан'],registryRaw:['Registry status and notices','Статусы и примечания реестра'],
    http:['HTTP redirect','Перенаправление HTTP'],refresh_header:['Refresh header','Заголовок Refresh'],meta_refresh:['HTML redirect','Перенаправление HTML'],response:['Final response','Конечный ответ'],from:['From','Откуда'],to:['To','Куда'],next:['Next address','Следующий адрес'],details:['Details','Подробнее'],finalAnswer:['Final response received','Конечный ответ получен'],routeStopped:['Inspection stopped','Проверка остановлена'],complete:['The final HTTP response was reached','Получен конечный HTTP-ответ'],redirect_loop:['Redirect loop','Цикл перенаправлений'],redirect_limit:['The 20-hop limit was reached','Достигнут лимит в 20 переходов'],time_limit:['Inspection time limit reached','Достигнут лимит времени'],http_error:['The site returned an HTTP error','Сайт вернул ошибку HTTP'],
    blocked_address:['Private or reserved addresses are blocked','Локальные и служебные адреса заблокированы'],invalid_url:['Enter a public HTTP or HTTPS website address','Введи публичный адрес сайта с HTTP или HTTPS'],request_timeout:['The service took too long. Retry the request.','Сервис не успел ответить. Повтори запрос.'],source_unavailable:['The service could not complete this request','Сервис не смог выполнить запрос'],browser_unavailable:['The remote browser is unavailable','Внешний браузер недоступен'],screenshot_unavailable:['The screenshot service could not return an image. You can retry.','Сервис снимков не вернул изображение. Можно повторить запрос.'],notDeployed:['This server has no URL inspection endpoint','На этом сервере нет обработчика проверки URL'],rateLimit:['Too many requests. Retry in a minute.','Слишком много запросов. Повтори через минуту.'],
    scope:['The server follows HTTP and HTML redirects, with a limit of 20 hops and 2 MiB of HTML per page. Page JavaScript is not run in this stage.','Сервер отслеживает HTTP- и HTML-переходы: до 20 шагов и 2 МиБ HTML на страницу. На этом этапе JavaScript страницы не запускается.'],jsCandidates:['Destinations mentioned by inline JavaScript; execution has not been confirmed','Адреса из встроенного JavaScript; выполнение переходов не подтверждено'],pageText:['Page text','Текст страницы'],
    unencrypted_input:['The input address uses HTTP','Исходный адрес использует HTTP'],cross_domain_redirect:['The route changes the registered domain','Маршрут меняет зарегистрированный домен'],https_downgrade:['A redirect changes HTTPS to HTTP','Переход меняет HTTPS на HTTP'],body_truncated:['The HTML response exceeded the reading limit','HTML-ответ превысил лимит чтения'],recent_domain:['The domain was registered within the last 30 days','Домен зарегистрирован за последние 30 дней'],
    noActivity:['No page request completed','Ни один запрос страницы не завершился'],pageRequestScope:['Requests made by this inspection: page loads and resources listed in its HTML. JavaScript is not executed.','Запросы этой проверки: загрузки страницы и ресурсы из её HTML. JavaScript не выполняется.'],requestCap:['Some resources were outside the inspection limit','Часть ресурсов оказалась за лимитом проверки'],blocked:['Blocked or failed','Блокировка или ошибка'],elapsed:['Time','Время'],searchRequests:['Filter by address or type','Фильтр по адресу или типу'],type:['Type','Тип'],value:['Value','Значение'],ttl:['TTL, seconds','TTL, секунды'],address:['Address','Адрес'],method:['Method','Метод'],noRecords:['No records returned','Записи не получены'],dnsMissing:['DNS source did not respond','Источник DNS не ответил'],result:['Result','Результат'],count:['requests','запросов'],
    tls:['TLS certificate','TLS-сертификат'],issuer:['Issuer','Выдан'],validFrom:['Valid from','Действует с'],validTo:['Valid until','Действует до'],protocol:['Protocol','Протокол'],certificateHost:['Common name (CN)','Общее имя (CN)'],fingerprint:['SHA-256 fingerprint','Отпечаток SHA-256'],noTLS:['No verified TLS certificate was returned','Проверенный TLS-сертификат не получен'],headers:['Response headers','Заголовки ответа'],ip:['IP address','IP-адрес'],prefix:['Network prefix','Префикс сети'],asn:['Autonomous system','Автономная система'],networkSource:['RIPEstat network record','Данные сети RIPEstat'],noNetwork:['Network details were not returned','Сведения о сети не получены'],present:['Present','Присутствует'],absent:['Not returned','Не получен'],captured:['Image retrieved','Изображение получено'],cachedImage:['Cached capture','Сохранённый снимок'],
  };
  words.remote_backend_required=['An external inspection service is required. Direct requests from this computer are disabled.','Нужен внешний сервер проверки. Прямые обращения с этого компьютера отключены.'];
  words.remote_backend_unavailable=['The external inspection service is unavailable. No direct local requests were made.','Внешняя проверка недоступна. Прямые локальные запросы не выполнялись.'];
  const ru=()=>window.uiLang==='ru',t=key=>words[key]?.[ru()?1:0]||key;
  const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const locale=()=>ru()?'ru-RU':'en-GB';
  const date=value=>{const d=new Date(value);return value&&!Number.isNaN(d.valueOf())?d.toLocaleDateString(locale(),{year:'numeric',month:'short',day:'numeric'}):t('unknown');};
  const host=url=>{try{return new URL(url).hostname;}catch{return url;}};
  const routeLabel=(value,peers=[])=>{
    try{
      const url=new URL(value),same=peers.map(item=>{try{return new URL(item);}catch{return null;}}).filter(item=>item?.hostname===url.hostname);
      if(!same.length)return url.hostname;
      const name=url.hostname+url.pathname+url.search;
      return same.some(item=>item.pathname===url.pathname&&item.search===url.search&&item.protocol!==url.protocol)?url.protocol+'//'+name:name;
    }catch{return value;}
  };
  const external=(url,label)=>{try{const u=new URL(url);if(!['https:','http:'].includes(u.protocol))return esc(label);return '<a target="_blank" rel="noopener noreferrer" href="'+esc(u.href)+'">'+esc(label)+'</a>';}catch{return esc(label);}};
  const imageOK=value=>/^data:image\/(png|jpeg|webp|gif);base64,[a-zA-Z0-9+/=]+$/.test(value||'');
  const arrow='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12h16m-6-6 6 6-6 6"/></svg>';
  function message(key,error=false){messageKey=key;$('scMessage').hidden=!key;$('scMessageText').textContent=key?t(key):'';$('scMessage').dataset.error=String(error);}
  function busyState(on){busy=on;$('scSubmit').disabled=on;$('scURL').readOnly=on;$('scBrowse').disabled=on;$('scCancel').hidden=!on;$('scForm').setAttribute('aria-busy',String(on));$('scScreenshot').dataset.loading=String(on&&messageKey==='browsing');}
  function cancel(){generation++;controller?.abort();controller=null;busyState(false);if(['checking','browsing'].includes(messageKey))message('canceled');}
  function clearAll(){
    cancel();report=preview=null;requestQuery='';message('');$('scURL').value='';
    if($('scImageDialog').open)$('scImageDialog').close();$('scImageFull').removeAttribute('src');
    ['scHost','scChecked','scStats','scRoute','scRouteSummary','scScope','scObservations','scPageText','scDomain','scDNS','scSecurity','scActivity'].forEach(id=>$(id).replaceChildren());
    $('scPreviewURL').textContent='';$('scPreviewProvider').textContent='Remote';$('scExpand').hidden=$('scDownloadShot').hidden=true;
    $('scScreenshot').innerHTML='<div class="sc-preview-placeholder"><p>'+esc(t('previewEmpty'))+'</p></div>';
    selectTab('Overview');render();$('scURL').focus();
  }
  async function call(name,url,signal){
    const response=await fetch(endpoint+name,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({url}),signal,cache:'no-store'});
    if(response.status===429)throw Error('rateLimit');
    if(response.status===404||!response.headers.get('content-type')?.includes('application/json'))throw Error('notDeployed');
    const data=await response.json();if(!response.ok||data.error)throw Error(data.error||'source_unavailable');return data;
  }
  function selectTab(name){document.querySelectorAll('[data-sc-tab]').forEach(button=>{const selected=button.dataset.scTab===name;button.setAttribute('aria-selected',String(selected));button.tabIndex=selected?0:-1;$('sc'+button.dataset.scTab).hidden=!selected;});}
  function rows(entries){return '<dl class="sc-dossier">'+entries.map(([label,value,mono])=>'<div><dt>'+esc(label)+'</dt><dd'+(mono?' class="sc-mono"':'')+'>'+esc(value??t('unknown'))+'</dd></div>').join('')+'</dl>';}
  function dossier(domain){
    if(!domain)return '';
    const age=domain.registered?Math.floor((Date.now()-new Date(domain.registered))/86400000):null;
    let html=domain.unavailable?'<p class="sc-muted">'+esc(t('domainMissing'))+'</p>':rows([
      [t('domain'),domain.domain,true],[t('registered'),date(domain.registered)],[t('age'),age!==null&&age>=0?(age<365?age+' '+t('days'):(age/365.2425).toFixed(1)+(ru()?' года':' years')):null],
      [t('registrar'),domain.registrar],[t('updated'),date(domain.updated)],[t('expires'),date(domain.expires)],[t('nameservers'),domain.nameservers?.join('\n'),true],['DNSSEC',domain.dnssec===true?t('signed'):domain.dnssec===false?t('notSigned'):null]
    ]);
    if(domain.status?.length||domain.notices?.length)html+='<details class="sc-raw-details"><summary>'+esc(t('registryRaw'))+'</summary>'+[...(domain.status||[]),...(domain.notices||[])].map(value=>'<p>'+esc(value)+'</p>').join('')+'</details>';
    if(domain.source)html+='<div class="sc-source">'+external(domain.source,'WHOIS / RDAP')+'<span>'+esc(t('source'))+'</span></div>';
    return html;
  }
  function renderRoute(){
    const hops=report.trace.hops;
    $('scRouteCount').textContent=hops.length+' HTTP';$('scRouteSubtitle').textContent=t(report.trace.stop==='complete'?'finalAnswer':'routeStopped');
    $('scRouteSummary').hidden=report.input===report.trace.finalURL&&!hops.some(row=>row.next);
    $('scRouteSummary').innerHTML='<div><small>'+esc(t('from'))+'</small><strong>'+esc(routeLabel(report.input,[report.trace.finalURL]))+'</strong></div>'+arrow+'<div><small>'+esc(t('to'))+'</small><strong>'+esc(routeLabel(report.trace.finalURL,[report.input]))+'</strong></div>';
    $('scRoute').innerHTML=hops.map((row,index)=>'<li><div class="sc-hop-head"><strong>'+esc(routeLabel(row.url,[hops[index-1]?.url,hops[index+1]?.url]))+'</strong><span class="sc-status'+(row.error||row.status>=400?' sc-bad':'')+'">'+esc(row.status||'—')+'</span></div><div class="sc-hop-url">'+esc(row.url)+'</div><div class="sc-hop-meta"><span>'+esc(t(row.type))+'</span>'+(row.ms!==undefined?'<span>'+esc(row.ms)+' ms</span>':'')+'</div>'+(row.error?'<p class="sc-card-note">'+esc(t(row.error))+'</p>':'')+(row.next?'<div class="sc-hop-next">'+esc(t('next'))+'<span>'+esc(row.next)+'</span></div>':'')+'<details class="sc-hop-details"><summary>'+esc(t('details'))+'</summary>'+rows([[t('ip'),row.ip,true],...(row.delay?[[t('meta_refresh'),row.delay+' s']]:[]),...Object.entries(row.headers||{}).map(([key,value])=>[key,value,true])])+'</details></li>').join('');
    $('scScope').innerHTML='<p>'+esc(t(report.trace.stop))+'</p><p>'+esc(t('scope'))+'</p>';
    $('scObservations').innerHTML=(report.observations||[]).filter(key=>key!=='javascript_candidates').map(key=>'<p class="sc-observation">'+esc(t(key))+'</p>').join('');
    if(report.trace.page?.scriptCandidates?.length)$('scObservations').innerHTML+='<p>'+esc(t('jsCandidates'))+'</p>'+report.trace.page.scriptCandidates.map(url=>'<p class="sc-hop-url">'+esc(url)+'</p>').join('');
  }
  function renderPage(page){$('scPageText').innerHTML=page?'<h3>'+esc(page.title||host(page.url||report.input))+'</h3>'+(page.description?'<p>'+esc(page.description)+'</p>':'')+(page.text?'<details><summary>'+esc(t('pageText'))+'</summary><p>'+esc(page.text)+'</p></details>':''):'';}
  function renderDNS(){
    let table='';
    for(const row of report.dns.records){const relevant=row.answers.filter(answer=>({A:1,AAAA:28,CNAME:5,MX:15,NS:2,TXT:16}[row.type])===answer.type);table+=relevant.length?relevant.map(a=>'<tr><td>'+esc(row.type)+'</td><td><code>'+esc(a.value)+'</code></td><td>'+esc(a.ttl)+'</td></tr>').join(''):'<tr><td>'+esc(row.type)+'</td><td class="sc-muted" colspan="2">'+esc(t(row.unavailable?'dnsMissing':'noRecords'))+'</td></tr>';}
    $('scDNS').innerHTML='<header class="sc-card-heading"><div><h2>'+esc(report.dns.host)+'</h2><p>Google Public DNS</p></div><span class="sc-chip">DNS</span></header><div class="sc-table-scroll"><table class="sc-table"><thead><tr><th>'+esc(t('type'))+'</th><th>'+esc(t('value'))+'</th><th>'+esc(t('ttl'))+'</th></tr></thead><tbody>'+table+'</tbody></table></div><div class="sc-source">'+external(report.dns.source,t('source'))+'</div>';
  }
  function renderSecurity(){
    const cert=report.certificate||report.trace.hops.at(-1)?.certificate,network=report.network,headers=report.trace.hops.at(-1)?.headers||report.trace.page?.headers||{};
    const certHTML=cert?rows([[t('protocol'),cert.protocol,true],[t('certificateHost'),cert.subject,true],[t('issuer'),cert.issuer],[t('validFrom'),date(cert.validFrom)],[t('validTo'),date(cert.validTo)],[t('fingerprint'),cert.fingerprint256,true]]):'<p class="sc-muted">'+esc(t('noTLS'))+'</p>';
    const networkHTML=network&&!network.unavailable?rows([[t('ip'),network.ip,true],[t('prefix'),network.prefix,true],[t('asn'),network.asns?.map(row=>'AS'+row.asn+' · '+row.holder).join('\n')]]):rows([[t('ip'),report.trace.hops.at(-1)?.ip,true]])+'<p class="sc-card-note">'+esc(t('noNetwork'))+'</p>';
    $('scSecurity').innerHTML='<header class="sc-card-heading"><h2>'+esc(t('connection'))+'</h2><span class="sc-chip">HTTPS</span></header><div class="sc-panel-grid"><section><h3>'+esc(t('tls'))+'</h3>'+certHTML+'</section><section><h3>'+esc(t('hosting'))+'</h3>'+networkHTML+(network?.source?'<div class="sc-source">'+external(network.source,t('networkSource'))+'</div>':'')+'</section></div><h3 class="sc-card-note">'+esc(t('headers'))+'</h3>'+rows(Object.entries(headers).map(([key,value])=>[key,value,true]));
  }
  function requestData(){
    if(!report)return null;
    if(preview?.activity?.length)return {rows:preview.activity,browser:true};
    return {rows:report.requests||report.trace.hops.map(row=>({...row,method:'GET',type:'document'})),browser:false};
  }
  function drawRequests(){
    const source=requestData();if(!source)return;
    const filtered=source.rows.filter(row=>(String(row.url)+' '+String(row.type||row.resource)+' '+String(row.method)).toLowerCase().includes(requestQuery.toLowerCase()));
    $('scRequestCount').textContent=filtered.length+' / '+source.rows.length;
    $('scRequestRows').innerHTML=filtered.map(row=>'<tr><td>'+esc(row.type||row.resource||'request')+'<div class="sc-request-label">'+esc(row.method||'GET')+'</div></td><td><code>'+esc(row.url)+'</code></td><td>'+esc(row.blocked?t('blocked'):row.status||'—')+'</td><td>'+esc(row.ms!==undefined?row.ms+' ms':'—')+'</td></tr>').join('');
  }
  function renderActivity(){
    const source=requestData();
    if(!source){$('scActivity').innerHTML='<header class="sc-card-heading"><h2>'+esc(t('requests'))+'</h2></header><p class="sc-muted">'+esc(t('noActivity'))+'</p>';return;}
    $('scActivity').innerHTML='<header class="sc-card-heading"><h2>'+esc(t('requests'))+'</h2><span class="sc-chip">'+(source.browser?'Browser':'HTTP')+'</span></header>'+(!source.browser?'<p class="sc-request-scope">'+esc(t('pageRequestScope'))+(report.requestScope?.capped?' '+esc(t('requestCap')):'')+'</p>':'')+'<div class="sc-request-toolbar"><input id="scRequestSearch" type="search" placeholder="'+esc(t('searchRequests'))+'" aria-label="'+esc(t('searchRequests'))+'" value="'+esc(requestQuery)+'"><span id="scRequestCount"></span></div><div class="sc-table-scroll"><table class="sc-table"><thead><tr><th>'+esc(t('type'))+'</th><th>'+esc(t('address'))+'</th><th>'+esc(t('result'))+'</th><th>'+esc(t('elapsed'))+'</th></tr></thead><tbody id="scRequestRows"></tbody></table></div>';
    drawRequests();$('scRequestSearch').addEventListener('input',event=>{requestQuery=event.target.value;drawRequests();});
  }
  function renderPreview(){
    const valid=imageOK(preview?.screenshot);
    $('scExpand').hidden=$('scDownloadShot').hidden=!valid;
    $('scPreviewProvider').textContent=preview?.provider||'Remote';
    if(valid){const img=document.createElement('img');img.src=preview.screenshot;img.alt=preview.title||t('preview');img.addEventListener('click',openImage);$('scScreenshot').replaceChildren(img);$('scPreviewURL').textContent=preview.finalURL||report.trace.finalURL;renderPage({title:preview.title||report.trace.page?.title,description:preview.text,url:preview.finalURL});const caption=document.createElement('p');caption.className='sc-card-note';caption.textContent=t(preview.cached?'cachedImage':'captured')+' · '+preview.provider+' · '+new Date(preview.checkedAt).toLocaleTimeString(locale(),{hour:'2-digit',minute:'2-digit'});$('scPageText').appendChild(caption);}
    else{$('scScreenshot').innerHTML='<div class="sc-preview-placeholder"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 16 5-5 5 5 3-3 5 5"/></svg><p>'+esc(t('previewEmpty'))+'</p></div>';renderPage(report.trace.page);}
  }
  function render(){
    $('scResults').hidden=!report;$('scIntro').hidden=!!report;if(!report)return;
    $('scHost').textContent=report.unicodeHost||report.host;$('scChecked').textContent=t('checked')+' '+new Date(report.checkedAt).toLocaleString(locale());
    const tls=report.trace.finalURL.startsWith('https:');$('scProtocol').textContent=tls?'HTTPS':'HTTP';$('scProtocol').dataset.http=String(!tls);
    const count=report.trace.hops.filter(row=>row.next).length,asn=report.network?.asns?.[0];
    const stats=[[t('registered'),date(report.domain.registered),t('registryDate')],[t('redirects'),String(count),host(report.trace.finalURL)],[asn?'ASN':t('ip'),asn?'AS'+asn.asn:report.trace.hops.at(-1)?.ip||t('unknown'),asn?.holder||t('hosting')]];
    $('scStats').innerHTML=stats.map(([label,value,note],i)=>'<div class="sc-stat"><div class="sc-stat-label">'+esc(label)+'</div><div class="sc-stat-value'+(i===0?' sc-stat-small':'')+'">'+esc(value)+'</div><div class="sc-stat-note">'+esc(note)+'</div></div>').join('');
    renderRoute();renderDNS();renderSecurity();renderActivity();
    $('scDomain').innerHTML=dossier(report.domain)+(report.finalDomain?'<h3 class="sc-card-note">'+esc(t('destinationDomain'))+'</h3>'+dossier(report.finalDomain):'');
    $('scPreviewURL').textContent=report.trace.finalURL;renderPreview();
  }
  function applyLanguage(){
    document.querySelectorAll('[data-sc-i18n]').forEach(el=>el.textContent=t(el.dataset.scI18n));
    document.querySelectorAll('[data-sc-title]').forEach(el=>{el.title=t(el.dataset.scTitle);el.setAttribute('aria-label',el.title);});
    document.querySelectorAll('[data-sc-aria]').forEach(el=>el.setAttribute('aria-label',t(el.dataset.scAria)));
    $('scURL').placeholder=ru()?'example.com или https://…':'example.com or https://…';if(messageKey)$('scMessageText').textContent=t(messageKey);render();
  }
  function save(content,mime,name){const url=URL.createObjectURL(new Blob([content],{type:mime}));const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  const filename=()=>report.host.replace(/[^a-zA-Z0-9.-]/g,'_');
  function openImage(){if(!imageOK(preview?.screenshot))return;$('scImageFull').src=preview.screenshot;$('scImageFull').alt=preview.title||t('preview');$('scImageDialog').showModal();}
  $('scForm').addEventListener('submit',async event=>{
    event.preventDefault();if(busy)return;cancel();const serial=generation;controller=new AbortController();report=preview=null;requestQuery='';render();selectTab('Overview');message('checking');busyState(true);
    try{const data=await call('site-inspect',$('scURL').value.trim(),controller.signal);if(serial!==generation)return;report=data;$('scURL').value=data.input;render();message(data.trace.stop==='complete'?'':'partial');}
    catch(error){if(serial===generation)message(error.name==='AbortError'?'canceled':words[error.message]?error.message:'source_unavailable',true);}
    finally{if(serial===generation){controller=null;busyState(false);}}
  });
  $('scBrowse').addEventListener('click',async()=>{
    if(!report||busy)return;const serial=generation;controller=new AbortController();message('browsing');busyState(true);
    try{const data=await call('site-browser',report.input,controller.signal);if(serial!==generation)return;preview=data;renderPreview();renderActivity();message('');}
    catch(error){if(serial===generation)message(words[error.message]?error.message:'screenshot_unavailable',true);}
    finally{if(serial===generation){controller=null;busyState(false);}}
  });
  $('scCancel').addEventListener('click',cancel);
  $('scClear').addEventListener('click',clearAll);
  $('scCopy').addEventListener('click',async()=>{if(!report)return;try{await navigator.clipboard.writeText(report.input);message('copied');}catch{message('copyUnavailable',true);}});
  $('scExpand').addEventListener('click',openImage);$('scImageClose').addEventListener('click',()=>$('scImageDialog').close());
  $('scImageDialog').addEventListener('click',event=>{if(event.target===$('scImageDialog')){const rect=event.target.getBoundingClientRect();if(event.clientX<rect.left||event.clientX>rect.right||event.clientY<rect.top||event.clientY>rect.bottom)event.target.close();}});
  $('scDownloadShot').addEventListener('click',()=>{if(!imageOK(preview?.screenshot))return;const ext=preview.screenshot.match(/^data:image\/(\w+)/)[1];const a=document.createElement('a');a.href=preview.screenshot;a.download='site-'+filename()+'.'+ext;a.click();});
  $('scExport').addEventListener('click',()=>{if(report)save(JSON.stringify({...report,preview:preview?{...preview,screenshot:undefined}:null},null,2),'application/json','site-'+filename()+'.json');});
  $('scExportHTML').addEventListener('click',()=>{
    if(!report)return;
    const html='<!doctype html><html lang="'+(ru()?'ru':'en')+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>'+esc(report.host)+' — '+esc(t('saveReport'))+'</title><style>body{margin:40px auto;padding:0 24px;max-width:1000px;color:#20252d;background:#fff;font:15px/1.6 system-ui}h1{font-size:28px}h2{font-size:20px;margin-top:32px}p{overflow-wrap:anywhere}a{color:#285bc1}li{margin:16px 0}dl>div{display:grid;grid-template-columns:160px 1fr;border-top:1px solid #ddd;padding:10px 0}dt{color:#657080}dd{margin:0;overflow-wrap:anywhere;white-space:pre-line}img{max-width:100%;height:auto;border:1px solid #ddd}.sc-source{margin-top:16px;font-size:13px}details{margin-top:12px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #ddd}code{overflow-wrap:anywhere}@media print{body{margin:0}img{max-height:500px;object-fit:contain}}</style><h1>'+esc(report.host)+'</h1><p>'+esc(report.input)+'<br>'+esc(t('checked'))+' '+esc(new Date(report.checkedAt).toLocaleString(locale()))+'</p><h2>'+esc(t('domain'))+'</h2>'+dossier(report.domain)+'<h2>'+esc(t('route'))+'</h2><ol>'+report.trace.hops.map(row=>'<li><strong>'+esc(row.status||'—')+'</strong> '+esc(row.url)+'<br>'+esc(t(row.type))+(row.ip?' · '+esc(row.ip):'')+'</li>').join('')+'</ol><h2>'+esc(t('preview'))+'</h2>'+(imageOK(preview?.screenshot)?'<img alt="'+esc(t('preview'))+'" src="'+preview.screenshot+'"><p>'+esc(preview.provider)+' · '+esc(date(preview.checkedAt))+'</p>':'<p>'+esc(t('previewEmpty'))+'</p>')+'<h2>'+esc(t('checkDetails'))+'</h2><p>'+esc(t('scope'))+'</p></html>';
    save(html,'text/html','site-'+filename()+'.html');
  });
  const tabs=Array.from(document.querySelectorAll('[data-sc-tab]'));
  tabs.forEach((button,index)=>{button.addEventListener('click',()=>selectTab(button.dataset.scTab));button.addEventListener('keydown',event=>{const next=event.key==='ArrowRight'?(index+1)%tabs.length:event.key==='ArrowLeft'?(index+tabs.length-1)%tabs.length:event.key==='Home'?0:event.key==='End'?tabs.length-1:null;if(next!==null){event.preventDefault();selectTab(tabs[next].dataset.scTab);tabs[next].focus();}});});
  window.SiteCheck={applyLanguage,cancel,clear:clearAll};applyLanguage();
})();
