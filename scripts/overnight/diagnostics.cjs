'use strict';
const {group,p95,round,sum,iso}=require('./metrics.cjs');
const {lanes}=require('./plan.cjs');
const fields=['dns','tcp','tls','http','load'];
const distinct=items=>[...new Set(items)];
// Only a directly observed stage enters its network denominator. Chromium can
// reuse a socket, a DNS result or a cached document without any new exchange.
function stages(v){
  const first=v.trace?.first;
  const r={dns:'unknown',tcp:'unknown',tls:'unknown',http:'unknown',load:'unknown'};
  if(v.category==='skipped')return r;
  const error=first?.error||'';
  if(first?.cached)r.dns=r.tcp=r.tls='cache';
  else if(first?.reused)r.dns=r.tcp=r.tls='reuse';
  else if(first){
    if(/^(ERR_NAME_NOT_RESOLVED|ERR_DNS_|ERR_NAME_RESOLUTION)/.test(error))r.dns='failed';
    else if(/^(ERR_CERT_|ERR_SSL_|ERR_TLS_)/.test(error)){
      r.tls='failed';r.tcp='ok';
    }else if(/^ERR_(CONNECTION_REFUSED|CONNECTION_TIMED_OUT|ADDRESS_UNREACHABLE|CONNECTION_FAILED)$/.test(error)){
      r.tcp='failed';
    }else if(first.status>0){
      if(Number.isFinite(first.tcp))r.tcp='ok';
      if(first.https&&first.secure&&Number.isFinite(first.tls))r.tls='ok';
    }
    if(Number.isFinite(first.dns)&&r.dns!=='failed')r.dns='ok';
  }
  if(v.status>=200)r.http=v.status<400?'ok':'failed';
  if(!['tool','skipped'].includes(v.category)){
    r.load=r.http==='ok'&&v.dom!=null&&v.load!=null?'ok':'failed';
  }
  return r;
}
function stageSummary(rows){
  const result={total:rows.length};
  for(const key of fields){
    const select=state=>rows.filter(v=>v.stages[key]===state);
    const good=select('ok'),ok=good.length,fail=select('failed').length;
    const measured=ok+fail,denom=['http','load'].includes(key)?rows.length:measured;
    result[key]={ok,fail,measured,rate:denom?round(ok*100/denom,3):null,denom,
      cache:select('cache').length,reuse:select('reuse').length,unknown:select('unknown').length,
      p95:p95(good.map(v=>key==='http'?v.response:key==='load'?v.load:v.trace?.first?.[key]))};
  }
  return result;
}
function resourceStats(rows,domainWarnings=[]){
  const alerts=group(domainWarnings,p=>p.host);
  const totals={started:0,done:0,failed:0,slow:0,pending:0,truncated:0};
  const items=[];
  // An iframe may remain open in the parent CDP session even on a successful
  // visit. Compare the same host and path on the same site, ignoring queries.
  const pendingOnSuccess=new Set();
  const resourceKey=r=>[r.site,r.host,r.type,r.key].join('|');
  for(const v of rows){
    if(!v.trace)continue;
    for(const k in v.trace.counts)totals[k]+=v.trace.counts[k];
    if(v.trace.truncated)totals.truncated++;
    for(const r of v.trace.resources){
      const timeout=['DOM_TIMEOUT','LOAD_TIMEOUT','TIMEOUT'].includes(v.error);
      const pending=r.outcome==='pending';
      const background=['WebSocket','EventSource','Ping','Fetch','XHR','Media'].includes(r.type);
      const suspect=pending && timeout && r.ms>=3000;
      const item={...r,time:v.time,utc:iso(v.time),site:v.id,lane:v.lane,phase:v.phase,
        pageError:v.error,suspect,background};
      if(suspect&&Number.isFinite(v.end)){
        const nearby=(alerts.get(r.host)||[]).filter(p=>{
          const observed=Date.parse(p.utc);
          return observed>=v.end-r.ms&&observed<=v.end+10000;
        });
        item.warning=distinct(nearby.map(p=>p.reason)).join(', ');
      }
      if(pending&&v.stages?.load==='ok')pendingOnSuccess.add(resourceKey(item));
      items.push(item);
    }
  }
  const suspects=items.filter(r=>r.suspect);
  for(const item of suspects)item.alsoPendingOnSuccess=pendingOnSuccess.has(resourceKey(item));
  totals.suspects=suspects.length;
  totals.suspectVisits=distinct(suspects.map(r=>r.site+'/'+r.time)).length;
  totals.alsoPendingOnSuccess=suspects.filter(r=>r.alsoPendingOnSuccess).length;
  return {totals,items};
}
// The service assigns domain numbers within one reason and exit. A ranking
// observed before the test may be truncated, so do not difference its entries.
function domainCounters(v){
  if(!v.reason.startsWith('DNS · '))return null;
  const keys=['domains','repeats','unattributed'];
  if(!keys.every(k=>/^\d+$/.test(v[k])))return null;
  const counts=Object.fromEntries(keys.map(k=>[k,Number(v[k])]));
  if(sum(Object.values(counts))!==v.tcp+v.udp)return null;
  return counts;
}
function domainRanking(text,counts){
  if(typeof text!=='string'||!/^\d{1,4}:\d{1,10}(,\d{1,4}:\d{1,10}){0,7}$/.test(text))return '';
  const rows=text.split(',').map(p=>p.split(':').map(Number));
  if(new Set(rows.map(([id])=>id)).size!==rows.length||
     rows.some(([id,n])=>!id||id>counts.domains||n<2)||sum(rows.map(([,n])=>n-1))>counts.repeats)return '';
  return text;
}
// Use the report's stable group start time, not its position in the rolling
// history. Never add cumulative counters from successive snapshots.
function warnings(meta,samples){
  const dial=[],domains=[],counters=new Map(),history=new Map(),dns=new Map();
  function observe(list,time,baseline){
    for(const v of list||[]){
      const key=[v.session,v.key,v.first,v.reason].join('|');
      const prev=counters.get(key);
      counters.set(key,v);
      if(baseline)continue;
      const newGroup=Date.parse(v.first.replace(' UTC','Z').replace(' ','T'))>=meta.start;
      if(!prev&&!newGroup)continue;
      const tcp=v.tcp-(prev?.tcp||0),udp=v.udp-(prev?.udp||0);
      if(tcp<0||udp<0||!(tcp+udp))continue;
      dial.push({utc:iso(time),reason:v.reason,tcp,udp});
      const now=domainCounters(v),before=prev&&domainCounters(prev);
      if(!now||(prev&&!before))continue;
      const keys=Object.keys(now);
      if(keys.some(k=>now[k]<(before?.[k]||0)))continue;
      const g=dns.get(key)||{group:dns.size+1,reason:v.reason,domains:0,repeats:0,unattributed:0};
      for(const k of keys)g[k]+=now[k]-(before?.[k]||0);
      g.by_domain=newGroup&&g.repeats===now.repeats?domainRanking(v.by_domain,now):'';
      dns.set(key,g);
    }
  }
  observe(meta.dialBaseline,meta.start,true);
  for(const s of samples){
    observe(s.summary?.dial,s.time,false);
    for(const p of s.problems||[]){
      const key=[p.id,p.via,p.reason].join('|');
      const prev=history.get(key);
      history.set(key,p);
      if(!prev&&meta.watchBefore==='1'&&s===samples[0])continue;
      const n=p.count-(prev?.count||0);
      if(n>0)domains.push({utc:iso(s.time),host:p.id,lane:p.via,reason:p.reason,count:n,last:p.time});
    }
  }
  const byReason=[...group(dial,d=>d.reason)].map(([reason,vs])=>({reason,tcp:sum(vs.map(v=>v.tcp)),udp:sum(vs.map(v=>v.udp)),
    first:vs[0].utc,last:vs.at(-1).utc})).sort((a,b)=>(b.tcp+b.udp)-(a.tcp+a.udp));
  const byDomain=[...group(domains,p=>[p.host,p.lane,p.reason].join('|'))].map(([,vs])=>({
    ...vs.at(-1),count:sum(vs.map(v=>v.count))})).sort((a,b)=>b.count-a.count);
  return {dial,domains,byReason,byDomain,dnsGroups:[...dns.values()],tcp:sum(dial.map(v=>v.tcp)),udp:sum(dial.map(v=>v.udp)),
    named:sum(domains.map(p=>p.count)),snapshots:samples.filter(s=>Array.isArray(s.summary?.dial)).length};
}
function addressMap(meta,addresses,visits,flows){
  const configured=new Map(meta.sites.map(s=>[s.id,s]));
  const domain=new Map();
  function record(id){
    if(!domain.has(id))domain.set(id,{id,site:!!configured.get(id),lane:configured.get(id)?.lane,
      fake:new Set(),real:new Set(),sources:new Set(),pages:new Set(),via:new Set()});
    return domain.get(id);
  }
  for(const s of meta.sites)record(s.id);
  for(const v of visits)for(const id of v.trace?.hosts||[])record(id).pages.add(v.id);
  for(const f of flows)if(f.via)record(f.id).via.add(f.via);
  for(const a of addresses){
    if(!['fake','real'].includes(a.kind)||a.id==='unknown')continue;
    const h=record(a.id);h[a.kind].add(a.token);h.sources.add(a.source);
  }
  const rows=[...domain.values()].map(v=>({id:v.id,site:v.site,lane:v.lane,pages:[...v.pages],via:[...v.via],
    real:[...v.real],fake:[...v.fake],sources:[...v.sources]}));
  function index(kind){
    const groups=new Map();
    for(const row of rows)for(const value of row[kind]){
      if(!groups.has(value))groups.set(value,[]);
      groups.get(value).push(row);
    }
    const shared=[...groups].filter(([,domains])=>domains.length>1).map(([token,items])=>({
      token,ids:items.map(v=>v.id),sites:items.filter(v=>v.site).map(v=>v.id),
      via:distinct(items.flatMap(v=>v.via)),lanes:distinct(items.filter(i=>i.site).map(v=>v.lane)),
      pages:distinct(items.flatMap(v=>v.pages))
    })).sort((a,b)=>b.sites.length-a.sites.length||b.ids.length-a.ids.length);
    return {unique:groups.size,shared,covered:rows.filter(r=>r[kind].length).length,
      mainCovered:rows.filter(r=>r.site&&r[kind].length).length,
      sharedMain:shared.filter(r=>r.sites.length>=2).length};
  }
  return {rows,real:index('real'),fake:index('fake')};
}
function inspect(a,addresses,flows){
  for(const row of a.rows)row.stages=stages(row);
  const pages=a.web.filter(v=>v.category!=='skipped');
  const breakdown={all:stageSummary(pages)};
  for(const lane of lanes)breakdown[lane]=stageSummary(pages.filter(v=>v.lane===lane));
  const bySite=Object.fromEntries([...group(pages,r=>r.id)].map(([id,rows])=>[id,stageSummary(rows)]));
  const warningsData=warnings(a.meta,a.samples);
  const resources=resourceStats(pages,warningsData.domains);
  const mapping=addressMap(a.meta,addresses,a.rows,flows);
  function coverage({unique,shared,covered,mainCovered,sharedMain}){
    return {unique,shared:shared.length,covered,mainCovered,sharedMain};
  }
  a.summary.diagnostics={breakdown,bySite,resources:resources.totals,
    warnings:{tcp:warningsData.tcp,udp:warningsData.udp,named:warningsData.named,reasons:warningsData.byReason,
      dnsGroups:warningsData.dnsGroups},
    real:coverage(mapping.real),fake:coverage(mapping.fake)};
  return {breakdown,bySite,resources,warnings:warningsData,mapping};
}
module.exports={fields,stages,stageSummary,resourceStats,warnings,addressMap,inspect};
