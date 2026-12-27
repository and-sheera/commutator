'use strict';
const fs=require('node:fs'),path=require('node:path');
const {lanes}=require('./plan.cjs');
const iso=t=>new Date(t).toISOString();
const round=(v,n=1)=>Number.isFinite(v)?Number(v.toFixed(n)):null;
const sum=vs=>vs.reduce((a,b)=>a+b,0);
const valid=xs=>xs.filter(Number.isFinite);
function mean(xs){const vs=valid(xs);return vs.length?sum(vs)/vs.length:null}
function p95(xs){const vs=valid(xs).sort((a,b)=>a-b);return vs.length?vs[Math.ceil(vs.length*.95)-1]:null}
function max(xs){const vs=valid(xs);return vs.length?Math.max(...vs):null}
function group(xs,key){
  const map=new Map();
  for(const x of xs){const k=key(x);if(!map.has(k))map.set(k,[]);map.get(k).push(x)}
  return map;
}
function category(v){
  if(v.status>=400)return 'HTTP';
  const e=v.error;
  if(!e)return 'ok';
  if(/^(LANE_UNAVAILABLE|PROTECTION_UNKNOWN|SLOT_MISSED|STOPPED|RATE_LIMITED)$/.test(e))return 'skipped';
  if(/DNS|NAME_NOT_RESOLVED|NAME_RESOLUTION/.test(e))return 'DNS';
  if(/TLS|CERT|SSL/.test(e))return 'TLS';
  if(/NAVIGATION_FAILED|BROWSER_ERROR/.test(e))return 'tool';
  if(/^(LOAD_TIMEOUT|DOM_TIMEOUT|NO_DOM)$/.test(e))return 'page';
  if(/CONTROL_/.test(e))return 'control';
  if(/TIMEOUT|TIMED_OUT/.test(e))return 'timeout';
  if(/CONNECTION|SOCKET|ADDRESS|NETWORK|INTERNET|TUNNEL/.test(e))return 'network';
  return 'other';
}
// Observations are sampled and not a packet trace. A matching hostname alone
// cannot establish the client's path (other Chrome tabs may use it too).
function match(v,flows){
  const nearby=flows.filter(f=>f.id===v.id && f.stamp>=v.time && f.stamp<=v.end+2400 && f.proto==='tcp');
  const first=v.firstFake||(!v.otherHost&&!v.cached?v.fake:null);
  const matched=nearby.filter(f=>first && f.fake===first && f.via);
  const exits=[...new Set(matched.map(f=>f.via))];
  const via=exits.length===1?exits[0]:'';
  return {via,observed:[...new Set(nearby.map(f=>f.via).filter(Boolean))].join('|'),
    route:exits.length>1?'ambiguous':!via?'unknown':via===v.lane?'match':'mismatch',
    policyMismatch:matched.some(f=>f.mismatch)};
}
function stats(vs){
  const tried=vs.filter(v=>v.category!=='skipped'),ok=tried.filter(v=>v.category==='ok');
  const known=tried.filter(v=>v.via);
  return {total:vs.length,tries:tried.length,skipped:vs.length-tried.length,ok:ok.length,
    success:tried.length?round(100*ok.length/tried.length,3):null,
    http:tried.filter(v=>v.status>=200 && v.status<400).length,
    errors:tried.length-ok.length,avg:round(mean(ok.map(v=>v.response))),p95:p95(ok.map(v=>v.response)),
    dom:p95(ok.map(v=>v.dom)),load:p95(ok.map(v=>v.load)),known:known.length,
    mismatch:known.filter(v=>v.route==='mismatch').length,policyMismatch:known.filter(v=>v.policyMismatch).length,
    unknown:tried.length-known.length,bytes:sum(tried.map(v=>v.bytes||0)),
    retries:tried.filter(v=>v.retry).length,recovered:ok.filter(v=>v.retry).length};
}
function sampleStats(samples,meta){
  const processes=[],outages=[],last=new Map(),down=new Map(),stateKeys=['protection',...lanes];
  const delta={dns:0,failed:0,denied:0,timeouts:0,stale:0,a:0};
  let prev=null,intervals=0,resets=0,gaps=0,procGaps=0,longestMs=0;
  let lastTime=meta.start;
  for(const s of samples){
    longestMs=Math.max(longestMs,s.time-lastTime);
    if(s.time-lastTime>16000)gaps++;
    lastTime=s.time;
    if(!s.processes?.length || s.procError)procGaps++;
    for(const p of s.processes||[]){
      const before=last.get(p.pid);
      const cpu=before&&before.clock<p.clock&&before.cpu<=p.cpu&&s.time-before.time<=20000?
        round((p.cpu-before.cpu)*100/(p.clock-before.clock)/meta.cores,3):null;
      processes.push({time:s.time,utc:iso(s.time),name:p.name,pid:p.pid,cpu,
        privateMB:round(p.memory/1048576,2),rssMB:round(p.rss/1048576,2),threads:p.threads,handles:p.handles});
      last.set(p.pid,{...p,time:s.time});
    }
    const now=s.summary;
    if(Number.isFinite(now?.dns)){
      if(prev){
        if(Object.keys(delta).some(k=>now[k]<prev[k]))resets++;
        else{
          intervals++;
          for(const k in delta)delta[k]+=now[k]-prev[k];
        }
      }
      prev=now;
    }
    if(!s.state)continue;
    for(const key of stateKeys){
      const value=s.state[key];
      const ready=value===(key==='protection'?'active':'Ready');
      if(!ready && !down.has(key))down.set(key,{lane:key,from:s.time,state:value||'unknown'});
      if(ready && down.has(key)){
        const d=down.get(key);down.delete(key);
        outages.push({...d,to:s.time,seconds:round((s.time-d.from)/1000)});
      }
    }
  }
  for(const d of down.values())outages.push({...d,to:null,seconds:null});
  const processSummary=[];
  for(const [name,rows] of group(processes,p=>p.name)){
    const buckets=[...group(rows,p=>p.time).values()];
    const aggregate=buckets.map(ps=>({privateMB:sum(ps.map(p=>p.privateMB)),rss:sum(ps.map(p=>p.rssMB)),
      cpu:ps.every(p=>p.cpu!==null)?sum(ps.map(p=>p.cpu)):null,
      handles:sum(ps.map(p=>p.handles)),threads:sum(ps.map(p=>p.threads))}));
    const first=aggregate[0],end=aggregate.at(-1),count=new Set(rows.map(r=>r.pid)).size;
    processSummary.push({name,samples:buckets.length,ids:count,added:count-buckets[0].length,
      avg:round(mean(aggregate.map(r=>r.cpu)),2),max:round(max(aggregate.map(r=>r.cpu)),2),
      first:round(first.privateMB),end:round(end.privateMB),peak:round(max(aggregate.map(r=>r.privateMB))),
      delta:round(end.privateMB-first.privateMB),threads:max(aggregate.map(r=>r.threads)),handles:max(aggregate.map(r=>r.handles)),
      handlesDelta:end.handles-first.handles});
  }
  // Engine counters include other applications and repeated dial attempts.
  const engine={};
  for(const lane of lanes){
    const points=samples.map(v=>v.lanes?.[lane]).filter(Boolean);
    const diff=k=>points.length<2?null:sum(points.slice(1).map((p,i)=>Math.max(0,p[k]-points[i][k])));
    engine[lane]={active:max(points.map(v=>v.active)),seen:diff('seen'),warnings:diff('fail'),points:points.length};
  }
  return {processes,processSummary,outages,delta:intervals?delta:null,resets,gaps,longestMs,procGaps,engine};
}
function analyze(meta,visits,samples,flows,events){
  const byId=group(flows,f=>f.id),plans=new Map(meta.sites.map(s=>[s.id,s.plan]));
  const last=new Map(),fake=new Map(),changes=[];
  const rows=visits.slice().sort((a,b)=>a.time-b.time).map(v=>{
    const route=match(v,byId.get(v.id)||[]);
    const which=category(v),before=last.get(v.id);
    const retry=!!before && !['ok','skipped'].includes(before.category) && which!=='skipped';
    const row={...v,utc:iso(v.time),plan:plans.get(v.id),category:which,retry,...route};
    if(which!=='skipped')last.set(v.id,row);
    if(v.fake && !v.otherHost){
      const prior=fake.get(v.fake);
      if(prior && prior.id!==v.id)changes.push({from:prior.id,to:v.id,time:v.time,crossRole:prior.lane!==v.lane});
      fake.set(v.fake,v);
    }
    return row;
  });
  const control=rows.filter(v=>v.control),web=rows.filter(v=>!v.control);
  const health=sampleStats(samples,meta);
  const total=stats(rows),pages=stats(web),controls=stats(control);
  const states=samples.filter(s=>s.state).length,active=max(samples.map(s=>s.active));
  const progress=meta.end||Math.max(meta.start,samples.at(-1)?.time||0,rows.at(-1)?.end||0);
  const duration=(progress-meta.start)/1000;
  const summary={...health,processes:undefined,total,pages,controls,duration:round(duration),states,active,
    samples:samples.length,changes:changes.length,crossRole:changes.filter(c=>c.crossRole).length,uniqueFake:fake.size,
    faults:events.filter(e=>/ERROR|UNAVAILABLE|RESTART|CHECK_/.test(e.code)).length,
    byLane:Object.fromEntries(lanes.map(lane=>[lane,stats(web.filter(r=>r.lane===lane))])),
    byPhase:Object.fromEntries(['normal','active','peak','idle'].map(k=>[k,stats(rows.filter(r=>r.phase===k))])),
    byError:Object.fromEntries([...group(rows.filter(r=>r.category!=='ok'),r=>r.status>=400?'HTTP_'+r.status:r.error)].map(([k,v])=>[k,v.length])),
    byVia:Object.fromEntries([...group(rows,v=>v.lane+'-'+(v.via||'unknown'))].map(([k,v])=>[k,v.length]))};
  return {meta,rows,web,control,samples,events,summary,processes:health.processes,changes};
}
function read(dir){
  const meta=JSON.parse(fs.readFileSync(path.join(dir,'run.json'),'utf8'));
  const load=name=>{
    const file=path.join(dir,name+'.jsonl');
    if(!fs.existsSync(file))return [];
    const lines=fs.readFileSync(file,'utf8').split('\n');
    return lines.filter((s,i)=>s&&i<lines.length-1).map(s=>JSON.parse(s));
  };
  const flows=load('flows');
  const a=analyze(meta,load('visits'),load('samples'),flows,load('events'));
  if(meta.revision>=3){
    a.detail=require('./diagnostics.cjs').inspect(a,load('addresses'),flows);
    if(meta.localAddresses)a.privateMap={names:new Map(load('private-names').map(r=>[r.id,r.host])),
      ips:new Map(load('private-ips').map(r=>[r.token,r.ip]))};
  }
  return a;
}
function csv(rows,fields){
  function quote(v){
    let t=String(v??'');
    if(typeof v==='string' && /^[=\-+@\t\r]/.test(t))t="'"+t;
    return /[;"\n\r]/.test(t)?'"'+t.replaceAll('"','""')+'"':t;
  }
  return '\uFEFF'+[fields.join(';'),...rows.map(r=>fields.map(k=>quote(r[k])).join(';'))].join('\r\n')+'\r\n';
}
function exportData(dir,a){
  const write=(name,rows,keys)=>fs.writeFileSync(path.join(dir,name+'.csv'),csv(rows,keys.split(' ')));
  write('visits',a.rows,'utc phase parallel id lane control plan via observed route policyMismatch status category error response dom load dnsMs tcpMs tlsMs bytes redirects otherHost cached firstFake fake ipTag retry');
  write('processes',a.processes,'utc name pid cpu privateMB rssMB handles threads');
  write('monitor',a.samples.map(s=>({utc:iso(s.time),...s,...s.state,...s.summary,
    ...Object.fromEntries(lanes.flatMap(l=>['active','seen','fail'].map(k=>[l+'_'+k,s.lanes?.[l]?.[k]])))})),
    'utc phase health protection work direct personal watch active down up dns failed timeouts denied stale fake capacity a pending work_active direct_active personal_active work_seen direct_seen personal_seen work_fail direct_fail personal_fail procError serviceError');
  write('outages',a.summary.outages.map(o=>({...o,from:iso(o.from),to:o.to?iso(o.to):''})),'lane state from to seconds');
  if(a.detail){
    const {resources,warnings,mapping}=a.detail;
    write('stages',a.rows.map(v=>({utc:v.utc,site:v.id,lane:v.lane,control:v.control,...v.stages,
      firstStatus:v.trace?.first?.status,status:v.status,limit:v.limit,error:v.error,
      dnsMs:v.trace?.first?.dns,tcpMs:v.trace?.first?.tcp,tlsMs:v.trace?.first?.tls,
      headersMs:v.response,domMs:v.dom,loadMs:v.load})),
      'utc site lane control dns tcp tls http load firstStatus status limit error dnsMs tcpMs tlsMs headersMs domMs loadMs');
    write('resources',resources.items,'utc site lane phase pageError host key type ext outcome stage suspect alsoPendingOnSuccess warning background ms headers status error bytes');
    write('warnings',warnings.dial,'utc reason tcp udp');
    write('warning-hosts',warnings.domains,'utc host lane reason count last');
    write('addresses',mapping.rows,'id site lane via pages fake real sources');
    write('shared', ['real','fake'].flatMap(kind=>mapping[kind].shared.map(g=>({kind,...g}))),
      'kind token ids sites via pages');
  }
  fs.writeFileSync(path.join(dir,'summary.json'),JSON.stringify(a.summary,null,2));
}
module.exports={iso,round,sum,mean,max,p95,group,category,match,stats,analyze,read,csv,exportData};
