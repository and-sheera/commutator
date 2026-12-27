'use strict';
const fs=require('node:fs'),path=require('node:path');
const {spawn}=require('node:child_process');
const readline=require('node:readline');
const {setTimeout:sleep}=require('node:timers/promises');
const {launch,tag}=require('./browser.cjs');
const {fakeIP}=require('./network.cjs');
const {isIPv4}=require('node:net');
const {sites,presets,schedule,phase,allowed}=require('./plan.cjs');
const {build}=require('./report.cjs');
const root=path.resolve(__dirname,'../../local/overnight');
function sensor(){
  const worker=spawn(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),
    ['-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',path.join(__dirname,'sensor.ps1')],
    {windowsHide:true,stdio:['pipe','pipe','inherit']});
  let pending,dead=false;
  const fail=()=>{dead=true;pending?.(null)};
  worker.on('error',fail);worker.stdin.on('error',fail);worker.on('exit',fail);
  readline.createInterface({input:worker.stdout}).on('line',line=>{
    try{pending?.(JSON.parse(line))}catch{fail()}
  });
  return {end(){worker.stdin.end()},request(cmd,extra={}){
    return new Promise((resolve,reject)=>{
      if(dead||pending)return reject(Error('SENSOR_UNAVAILABLE'));
      const timer=setTimeout(()=>{fail();worker.stdin.end()},cmd==='init'?45000:25000);
      pending=result=>{
        pending=null;clearTimeout(timer);
        if(!result||result.error)reject(Error('SENSOR_FAILED_'+(result?.line||0)));
        else resolve(result);
      };
      worker.stdin.write(JSON.stringify({cmd,...extra})+'\n');
    });
  }};
}
async function main(){
  const [mode,...flags]=process.argv.slice(2);
  if(!Object.hasOwn(presets,mode)||flags.some(f=>!['--watch','--allow-work-mismatch','--local-addresses','--headless-stores','--edge-stores'].includes(f)))
    throw Error('USE_pilot_OR_night_OR_stores');
  const config=JSON.parse(fs.readFileSync(path.join(root,'sites.json'),'utf8').replace(/^\uFEFF/,''));
  const all=sites(config).filter(s=>mode==='stores'?s.store:!s.storesOnly);
  if(!all.length)throw Error(mode==='stores'?'NO_STORES_CONFIGURED':'NO_SITES');
  const controller=new AbortController(),signal=controller.signal;
  require('node:events').setMaxListeners(30,signal);
  for(const name of ['SIGINT','SIGBREAK','SIGTERM'])process.on(name,()=>controller.abort());
  const worker=sensor();
  const id=mode+'-'+new Date().toISOString().replace(/[:.]/g,'-');
  const dir=path.join(root,id);
  const meta={mode,duration:presets[mode],id,completed:false,revision:4,localAddresses:flags.includes('--local-addresses')};
  function save(){
    const file=path.join(dir,'run.json');
    fs.writeFileSync(file+'.tmp',JSON.stringify(meta,null,2));
    fs.renameSync(file+'.tmp',file);
  }
  function log(type,data){
    fs.appendFileSync(path.join(dir,type+'.jsonl'),JSON.stringify(data)+'\n');
  }
  const names=new Map(all.map(s=>[s.host,s.id])),more=[],seenIPs=new Set();
  function remember(id,host){
    if(meta.localAddresses)log('private-names',{id,host});
  }
  const trace={
    identify(host){
      host=host.toLowerCase().replace(/\.$/,'');
      if(names.has(host))return names.get(host);
      if(!/^[a-z0-9._-]{1,253}$/.test(host)||names.size>=15000)return 'unknown';
      const id='r'+(names.size+1);
      names.set(host,id);more.push({host,id});remember(id,host);
      return id;
    },
    address(id,ip,source){
      if(!isIPv4(ip)||id==='unknown'||ip.startsWith('127.')||ip==='0.0.0.0')return;
      const key=[id,ip,source].join('|');
      if(seenIPs.has(key))return;
      seenIPs.add(key);
      log('addresses',{time:Date.now(),id,token:tag(ip),kind:fakeIP(ip)?'fake':'real',source});
      if(meta.localAddresses)log('private-ips',{token:tag(ip),ip});
    }
  };
  // Never publish the engine's internal lane identifiers. Preserve their identity
  // only to calculate increments when the recent warning list changes order.
  function sanitize(summary){
    for(const g of summary?.dial||[])g.key=tag(g.key);
  }
  let browser,shops,poll,polling=false,tick,timer,watch=false,started=false,latest,failedPolls=0;
  function event(code){console.log(new Date().toISOString(),code);if(started)log('events',{time:Date.now(),code})}
  async function sample(){
    if(polling)return;
    polling=true;
    try{
      const data=await worker.request('sample',{more:more.splice(0,2000)});
      sanitize(data.summary);
      const time=Date.now();
      for(const row of data.flows){
        if(row.stamp<meta.start)continue;
        if(row.fake)trace.address(row.id,row.fake,'mihomo');
        if(row.target)trace.address(row.id,row.target,'mihomo');
        delete row.target;
        if(row.fake)row.fake=tag(row.fake);
        if(row.port==='443'&&!flowKeys.has(row.stamp+'-'+row.id+'-'+row.fake+'-'+row.via)){
          flowKeys.add(row.stamp+'-'+row.id+'-'+row.fake+'-'+row.via);log('flows',row);
        }
      }
      delete data.flows;
      const state=data.state;
      latest={time,state};
      log('samples',{time,phase:phase(Math.max(0,Math.min(time-meta.start,meta.duration-1)),mode)[0],...data});
      failedPolls=0;
      if(!state||data.serviceError)event('MONITOR_UNAVAILABLE');
    }catch{
      latest=null;event('SENSOR_ERROR');
      if(++failedPolls>=3){process.exitCode=1;controller.abort()}
    }
    finally{polling=false}
  }
  const flowKeys=new Set();
  try{
    const init=await worker.request('init',{night:mode==='night',sites:all.map(({host,id})=>({host,id}))});
    if(init.state.protection!=='active')throw Error('PROTECTION_NOT_ACTIVE');
    const active=allowed(all,init.plans,flags.includes('--allow-work-mismatch'));
    if(!active.some(s=>!s.control))throw Error('NO_MATCHING_SITES');
    const slots=schedule(mode,active);
    const hasStores=active.some(s=>s.store);
    const windowed=hasStores&&!flags.includes('--headless-stores');
    const preferred=flags.includes('--edge-stores')?'edge':undefined;
    const startShops=()=>launch(signal,false,windowed,preferred);
    meta.browserMode=windowed?'window':'headless';
    if(active.some(s=>!s.store))browser=await launch(signal);
    if(hasStores){
      shops=await startShops();
      meta.storeBrowser=shops.engine;
    }
    fs.mkdirSync(dir,{recursive:true});
    for(const [host,id] of names)remember(id,host);
    sanitize(init.summary);
    meta.dialBaseline=init.summary.dial;
    Object.assign(meta,{browser:(browser||shops).version,cores:init.cores,version:init.summary.version,
      watchBefore:init.watch,sites:all.map(({id,lane,control,store})=>({id,lane,control,store,plan:init.plans[id]||'',enabled:active.some(s=>s.id===id)})),
      planned:slots.reduce((a,s)=>a+s.items.length,0)});
    if(flags.includes('--watch')){
      watch=true;
      const result=await worker.request('watch');
      if(result.watch!=='1')throw Error('WATCH_NOT_ENABLED');
      meta.temporaryWatch=result.changed;
    }
    meta.start=Date.now();started=true;save();event('START '+id);
    console.log('Каталог результатов',dir);
    const end=meta.start+meta.duration;
    const wait=async ms=>{if(ms>0)await sleep(ms,null,{signal}).catch(()=>{})};
    timer=setTimeout(()=>controller.abort(),meta.duration);
    const take=()=>{if(!polling)poll=sample()};
    take();tick=setInterval(take,10000);
    latest={state:init.state,time:meta.start};
    let previous='',count=0;
    const rateLimited=new Set();
    for(const slot of slots){
      await wait(meta.start+slot.offset-Date.now());
      if(signal.aborted||Date.now()>=end)break;
      if(slot.phase!==previous){
        if(previous){
          try{build(dir)}catch{event('REPORT_ERROR')}
        }
        event('PHASE_'+slot.phase);previous=slot.phase;
      }
      const late=Date.now()-meta.start-slot.offset;
      const stale=!latest || Date.now()-latest.time>26000;
      const blocked=stale || !['active','partial'].includes(latest.state?.protection);
      const rows=await Promise.all(slot.items.map(async s=>{
        const err=rateLimited.has(s.id)?'RATE_LIMITED':late>3500?'SLOT_MISSED':blocked?'PROTECTION_UNKNOWN':
          latest.state[s.lane]!=='Ready'?'LANE_UNAVAILABLE':'';
        const row=err?{time:Date.now(),id:s.id,control:s.control,lane:s.lane,error:err}:
          await (s.store?shops:browser).visit(s,Math.max(1000,slot.limit-late),trace);
        row.phase=slot.phase;row.slot=slot.offset;row.parallel=slot.items.length;
        if(row.status===429)rateLimited.add(s.id);
        log('visits',row);count++;return row;
      }));
      for(const shop of [false,true]){
        if(signal.aborted||!rows.some((r,i)=>!!slot.items[i].store===shop&&(r.closeFailed||r.error==='BROWSER_ERROR')))continue;
        event('BROWSER_RESTART');
        await (shop?shops:browser).close();
        if(shop)shops=await startShops();
        else browser=await launch(signal);
      }
    }
    await wait(end-Date.now());
    meta.completed=Date.now()>=end-100;
    meta.executed=count;
  }finally{
    clearTimeout(timer);clearInterval(tick);
    if(started)meta.end=Date.now();
    const closing=Promise.all([browser,shops].map(b=>b?.close().catch(()=>event('CLOSE_ERROR'))));
    try{
      await poll;
      if(started && meta.completed)await sample();
      if(watch){
        const result=await worker.request('restore');
        meta.watchAfter=result.watch;
        event('WATCH_AFTER_'+result.watch);
      }
    }catch{event('CHECK_TRAFFIC_SETTING');process.exitCode=1}
    finally{worker.end()}
    await closing;
    if(started){
      event(meta.completed?'COMPLETE':'INTERRUPTED');
      save();
      build(dir);
      console.log(path.join(dir,'report.html'));
    }
  }
}
if(require.main===module)main().catch(e=>{console.error(/^[A-Z_0-9]+$/.test(e.message)?e.message:'RUN_FAILED',e.code||'');process.exitCode=1});
module.exports={sensor,root};
