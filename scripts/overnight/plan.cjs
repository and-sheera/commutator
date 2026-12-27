'use strict';
const lanes=['work','direct','personal'];
const presets={pilot:900000,night:28800000,stores:45000};
const storeHosts=new Set(['www.komus.ru','www.ozon.ru']);
function canonical(host){
  const www='www.'+host;
  return storeHosts.has(www)?www:host;
}
function sites(config) {
  const seen=new Set(),items=[];
  function add(url,lane,id,control){
    const u=URL.parse(url);
    if(!control&&u)u.hostname=canonical(u.hostname);
    if(!u || u.protocol!=='https:' || u.username || u.password || u.port || u.search || u.hash ||
      !/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(u.hostname) ||
      (!control && u.pathname!=='/') || seen.has(u.hostname)) throw Error('INVALID_SITE_'+id);
    items.push({id,lane,control,host:u.hostname,url:u.href,...(!control&&storeHosts.has(u.hostname)?{store:true}:{})});
    seen.add(u.hostname);
  }
  for(const lane of lanes){
    const list=config[lane]||[];
    if(!Array.isArray(list)||list.length>(lane==='work'?50:150))throw Error('INVALID_LIST');
    list.forEach((v,i)=>{
      if(typeof v!=='string'||!/^[a-z0-9.-]+$/i.test(v))throw Error('INVALID_HOST');
      add('https://'+v+'/',lane,lane[0]+(i+1),false);
    });
    if(config.controls?.[lane]) add(config.controls[lane],lane,lane[0]+'0',true);
  }
  const omit=config.exclude??[];
  if(!Array.isArray(omit)||omit.some(id=>!items.some(site=>site.id===id)))throw Error('INVALID_EXCLUSION');
  const selected=items.filter(site=>!omit.includes(site.id)&&!excluded(site.host));
  const checks=config.storesOnly??[];
  if(!Array.isArray(checks)||checks.some(id=>!selected.some(site=>site.id===id&&site.store)))throw Error('INVALID_STORE');
  for(const s of selected)if(checks.includes(s.id))s.storesOnly=true;
  if(!selected.some(x=>!x.control))throw Error('NO_SITES');
  return selected;
}
function phase(ms,mode){
  const cycle=mode==='pilot'?900000:3600000;
  const fraction=(ms%cycle)/cycle;
  if(fraction<.5)return ['normal',1,12500];
  if(fraction<.75)return ['active',4,20000];
  if(fraction<5/6)return ['peak',10,30000];
  return ['idle',0,60000];
}
function schedule(mode,items){
  if(!Object.hasOwn(presets,mode))throw Error('INVALID_MODE');
  if(mode==='stores')return items.filter(s=>s.store).map((s,i)=>({
    offset:i*22000,phase:'normal',items:[s],limit:21000
  }));
  items=items.filter(s=>!s.storesOnly);
  const controls=items.filter(s=>s.control),queue=Object.fromEntries(lanes.map(l=>[l,items.filter(s=>s.lane===l&&!s.control)]));
  const slots=[],last=new Map();
  let pos=0,controlAt=0,nextControl=0;
  const scale=mode==='pilot'?0.25:1,cycle=3600000*scale;
  for(let base=0;base<presets[mode];base+=cycle){
    let t=base;
    for(const boundary of [.5,.75,5/6,1]){
      const end=base+Math.round(boundary*cycle);
      // Avoid manufacturing a timeout at the boundary between two load phases.
      while(t+12000<=end){
        const [name,n,step]=phase(t,mode);
        const batch=[];
        if(t>=controlAt && controls.length){
          batch.push(controls[nextControl++%controls.length]);
          controlAt=t+(mode==='pilot'?150000:300000);
        }
        let attempts=0;
        while(batch.length<n && attempts++<n*3+3){
          const q=queue[lanes[pos++%3]];
          if(q.length && t-(last.get(q[0].host)??-Infinity)>=90000){
            const site=q.shift();q.push(site);last.set(site.host,t);batch.push(site);
          }
        }
        slots.push({offset:t,phase:name,items:batch,limit:Math.min(11500,end-t-400)});
        t=Math.min(t+step,end);
      }
    }
  }
  return slots;
}
function allowed(items,plans,allowWork){
  return items.filter(s=>plans[s.id]===s.lane || (allowWork && s.lane==='work' && !s.control &&
    ['direct','personal'].includes(plans[s.id])));
}
function excluded(host){return /(^|\.)dns-shop\.ru$/i.test(host)}
module.exports={sites,lanes,presets,schedule,phase,allowed,storeHosts,canonical,excluded};
