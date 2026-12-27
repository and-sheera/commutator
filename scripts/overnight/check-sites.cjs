'use strict';
const fs=require('node:fs'),path=require('node:path');
const {sensor,root}=require('./run.cjs');
const {sites,canonical,excluded,storeHosts}=require('./plan.cjs');
const {launch}=require('./browser.cjs');
const key=host=>host.toLowerCase().replace(/^www\./,'');
const internal=host=>/\.(local|internal|localhost|home|lan|arpa)$/.test(host);
function candidates(config,extra=[]){
  if(!Array.isArray(extra)||extra.length>400)throw Error('INVALID_CANDIDATES');
  const omit=new Set((config.work||[]).map(key)),seen=new Map();
  for(const url of Object.values(config.controls||{}))if(url)omit.add(key(new URL(url).hostname));
  for(const lane of ['direct','personal']){
    (config[lane]||[]).forEach((h,i)=>{
      if(config.exclude?.includes(lane[0]+(i+1)))omit.add(key(h));
    });
  }
  const forbidden=host=>[...omit].some(o=>key(host)===o||key(host).endsWith('.'+o));
  for(const s of sites(config))if(!s.control&&s.lane!=='work'&&!forbidden(s.host)&&!internal(s.host))seen.set(key(s.host),{host:s.host});
  for(const item of extra){
    if(typeof item?.host!=='string')throw Error('INVALID_CANDIDATE');
    const host=canonical(item.host.toLowerCase());
    if(excluded(host)||forbidden(host))continue;
    const [valid]=sites({direct:[host]});
    if(valid.host!==host||internal(host))throw Error('INVALID_CANDIDATE');
    const s=seen.get(key(host))||{host};
    for(const k of ['ru','world'])if(Number.isInteger(item[k])&&item[k]>=1&&item[k]<=100)s[k]=item[k];
    seen.set(key(host),s);
  }
  return [...seen.values()].map((s,i)=>({...s,id:'c'+(i+1)}));
}
function outcome(r){
  const page=r.store||r.page;
  if(r.status===429||r.status===403||r.status===401||r.status===451||page==='access')return 'denied';
  if(page==='verification'||page==='login')return page;
  if(r.status>=400)return 'http';
  if(/TIMEOUT|TIMED_OUT/.test(r.error))return 'timeout';
  if(/^ERR_/.test(r.error))return 'network';
  if(r.error&&!r.error.startsWith('STORE_'))return 'tool';
  if(!(r.status>=200&&r.status<300&&r.dom!=null&&r.load!=null))return 'unknown';
  if(page==='store'||page==='open')return 'open';
  return page==='empty'?'empty':'unknown';
}
async function main(){
  const read=name=>JSON.parse(fs.readFileSync(path.join(root,name+'.json'),'utf8').replace(/^\uFEFF/,''));
  const args=process.argv.slice(2);
  if(args.length>1||args.length&&!['--candidates','--extra'].includes(args[0]))throw Error('INVALID_MODE');
  const cfg=read('sites'),list=candidates(cfg,args.length?read(args[0].slice(2)):[]);
  const items=args.includes('--extra')?list.slice(candidates(cfg).length):list;
  if(!items.length)throw Error('NO_SITES');
  const dir=path.join(root,'check-'+new Date().toISOString().replace(/[:.]/g,'-'));
  const worker=sensor(),ctl=new AbortController(),rows=[];
  for(const name of ['SIGINT','SIGBREAK','SIGTERM'])process.on(name,()=>ctl.abort());
  let browser,shops;
  try{
    const init=await worker.request('init',{night:false,sites:items.map(({host,id})=>({host,id}))});
    if(init.state.protection!=='active')throw Error('PROTECTION_NOT_ACTIVE');
    fs.mkdirSync(dir);
    console.log(dir,items.length);
    const todo=[];
    function save(row){
      rows.push(row);
      fs.appendFileSync(path.join(dir,'private-sites.jsonl'),JSON.stringify(row)+'\n');
      if(rows.length%20===0)console.log(rows.length,rows.filter(r=>r.result==='open').length,'open');
    }
    for(const {id,...s} of items){
      const lane=init.plans[id]||'';
      if(!['direct','personal'].includes(lane))save({...s,lane,time:Date.now(),result:'skipped',error:'ROUTE'});
      else todo.push({...s,lane,id,store:storeHosts.has(s.host)});
    }
    const shopQueue=todo.filter(s=>s.store),queue=todo.filter(s=>!s.store);
    if(queue.length)browser=await launch(ctl.signal);
    if(shopQueue.length)shops=await launch(ctl.signal,false,true);
    let update;
    async function consume(queue,app){
      while(queue.length&&!ctl.signal.aborted){
        const {id,store,...s}=queue.shift();
        update??=worker.request('state').finally(()=>{update=null});
        const state=await update;
        if(!['active','partial'].includes(state.protection)||state[s.lane]!=='Ready'){
          save({...s,time:Date.now(),result:'skipped',error:'NOT_READY'});continue;
        }
        const r=await app.visit({id,store,inspect:true,blocked:(cfg.work||[]).map(key),
          host:s.host,url:'https://'+s.host+'/',lane:s.lane},store?21000:11500);
        const {time,status,load,error}=r;
        save({...s,time,status,load,error,result:outcome(r)});
        if(store)console.log(s.host,status,r.store,error);
      }
    }
    const results=await Promise.allSettled([consume(shopQueue,shops),...Array.from({length:4},()=>consume(queue,browser))]);
    for(const r of results)if(r.status==='rejected')throw r.reason;
    if(rows.length!==items.length)throw Error('INTERRUPTED');
  }finally{
    worker.end();
    await Promise.all([browser?.close(),shops?.close()]);
    if(rows.length){
      require('./site-report.cjs').writeReport(dir,rows);
      console.log(path.join(dir,'private-sites.html'));
    }
  }
}
if(require.main===module)main().catch(e=>{console.error(/^[A-Z_0-9]+$/.test(e.message)?e.message:'CHECK_FAILED',e.code||'');process.exitCode=1});
module.exports={candidates,outcome};
