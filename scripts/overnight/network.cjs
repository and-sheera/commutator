'use strict';
const {isIPv4}=require('node:net');
const {performance}=require('node:perf_hooks');
const fakeIP=ip=>isIPv4(ip)&&/^198\.(18|19)\./.test(ip);
const elapsed=(t,a,b)=>t?.[a]>=0&&t[b]>=t[a]?Math.round(t[b]-t[a]):undefined;
const errorCode=s=>/^net::ERR_[A-Z0-9_]+$/.test(s)?s.slice(5):'ABORTED';

// Track each request by CDP id within one page. Chrome reuses the id for redirects.
// Never record cookies, authorization headers, URL paths, queries, or page text.
function networkLog(site,identify,tag,onAddress,clock=()=>performance.now()){
  const requests=new Map(),resources=[],counts={started:0,done:0,failed:0,slow:0,pending:0};
  const hosts=new Set();
  let first=null,documentId,limitHit=false;
  function response(id,r){
    const req=requests.get(id);
    if(!req||!r)return;
    const t=r.timing;
    req.cached=!!(req.cached||r.fromDiskCache||r.fromServiceWorker||r.fromPrefetchCache);
    req.reused=!!r.connectionReused;
    req.status=r.status;
    req.headers=Math.round(clock()-req.start);
    req.dns=elapsed(t,'dnsStart','dnsEnd');
    req.tls=elapsed(t,'sslStart','sslEnd');
    req.tcp=elapsed(t,'connectStart',t?.sslStart>=0?'sslStart':'connectEnd');
    req.secure=!!r.securityDetails&&r.securityState==='secure';
    if(!req.cached && isIPv4(r.remoteIPAddress)){
      const ip=r.remoteIPAddress;
      if(fakeIP(ip))req.fake=tag(ip);
      onAddress(req.host,ip,'browser');
    }
    if(req.initial && !first)first={...req};
  }
  function finish(id,reason='',unfinished=false){
    const r=requests.get(id);
    if(!r)return;
    requests.delete(id);
    r.ms=Math.round(clock()-r.start);
    if(reason)r.error=reason;
    if(r.initial && !first)first={...r};
    if(r.main)return;
    const failed=reason||r.status>=400;
    const slow=r.ms>=3000;
    if(unfinished)counts.pending++;
    else if(failed)counts.failed++;
    else counts.done++;
    if(slow)counts.slow++;
    if(!unfinished&&!slow&&!failed)return;
    r.outcome=unfinished?'pending':failed?'failed':'slow';
    r.stage=r.headers==null?'headers':'body';
    delete r.start;
    resources.push(r);
  }
  function receive(method,p,frame){
    const id=p.requestId;
    if(!id)return;
    if(method==='Network.requestWillBeSent'){
      if(requests.has(id)){
        response(id,p.redirectResponse);
        finish(id);
      }
      const u=URL.parse(p.request.url);
      if(!u||!['https:','http:'].includes(u.protocol))return;
      const main=p.type==='Document'&&p.frameId===frame;
      if(!main&&counts.started>=2500){limitHit=true;return}
      const host=identify(u.hostname);
      hosts.add(host);
      const initial=main&&!documentId;
      if(main)documentId=id;
      else counts.started++;
      const ext=u.pathname.match(/\.([a-z0-9]{1,6})$/i)?.[1]?.toLowerCase();
      requests.set(id,{host,type:p.type||'Other',main,initial,https:u.protocol==='https:',start:clock(),
        key:tag(u.origin+u.pathname).slice(0,10),ext:ext||'',bytes:0});
    }else if(method==='Network.requestServedFromCache'){
      const req=requests.get(id);if(req)req.cached=true;
    }else if(method==='Network.responseReceived')response(id,p.response);
    else if(method==='Network.dataReceived'){
      const req=requests.get(id);if(req)req.bytes+=p.dataLength||0;
    }else if(method==='Network.loadingFinished')finish(id);
    else if(method==='Network.loadingFailed')finish(id,errorCode(p.errorText));
  }
  function result(error){
    for(const id of requests.keys())finish(id,'',true);
    if(first){
      delete first.start;
      if(!first.status&&!first.error&&error)first.error=error;
    }
    // Preserve unfinished requests first if a page floods the trace.
    const order={pending:0,failed:1,slow:2};
    resources.sort((a,b)=>order[a.outcome]-order[b.outcome]||b.ms-a.ms);
    return {first,hosts:[...hosts],counts,resources:resources.slice(0,100),truncated:limitHit||resources.length>100};
  }
  return {receive,result};
}
module.exports={networkLog,fakeIP};
