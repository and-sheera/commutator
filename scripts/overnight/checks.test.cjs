'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {sites,schedule,allowed,lanes,phase,presets}=require('./plan.cjs');
const {analyze,match,category,p95,csv}=require('./metrics.cjs');
const {render,check}=require('./report.cjs');
const items=sites(Object.fromEntries(lanes.map(lane=>[lane,Array.from({length:12},(_,i)=>lane+i+'.test')])));
for(const mode of ['night','pilot'])test('duration, phase boundaries, host cooldown and concurrency '+mode,()=>{
  const plan=schedule(mode,items),last=new Map();
  const length=mode==='pilot'?900000:8*3600000;
  assert.equal(presets[mode],length);
  assert.equal(plan[0].offset,0);
  assert.equal(plan.filter(s=>s.phase==='normal' && s.offset%3600000===0).length,mode==='pilot'?1:8);
  assert.ok(plan.at(-1).offset>=length-60000);
  assert.ok(plan.some(s=>s.items.length===10));
  for(const s of plan){
    assert.ok(s.offset+s.limit<=length);
    assert.equal(s.phase,phase(s.offset,mode)[0]);
    assert.ok(s.items.length<=phase(s.offset,mode)[1]);
    for(const i of s.items){
      assert.ok(s.offset-(last.get(i.host)??-Infinity)>=90000);
      last.set(i.host,s.offset);
    }
  }
  assert.equal(phase(length/2/(mode==='night'?8:1),mode)[0],'active');
  assert.equal(phase(length-1000,mode)[0],'idle');
});
test('store visits keep site numbers and measure only the two configured storefronts',()=>{
  const list=sites({direct:['other.test','komus.ru','ozon.ru','www.dns-shop.ru','dns-shop.ru'],controls:{direct:'https://check.test/ip'}});
  const slots=schedule('stores',list);
  assert.deepEqual(slots.map(s=>s.items.map(i=>[i.id,i.host,i.url,i.store])),[
    [['d2','www.komus.ru','https://www.komus.ru/',true]],
    [['d3','www.ozon.ru','https://www.ozon.ru/',true]]
  ]);
  assert.ok(slots[0].limit<slots[1].offset);
  assert.ok(slots[1].offset+slots[1].limit<=presets.stores);
  assert.throws(()=>sites({direct:['www.komus.ru','komus.ru']}));
  assert.throws(()=>sites({direct:['www.ozon.ru','ozon.ru']}));
  assert.throws(()=>sites({direct:['other.test'],storesOnly:['d1']}));
  assert.deepEqual(list.map(i=>i.id),['d1','d2','d3','d0']);
  const limited=sites({direct:['komus.ru','ozon.ru'],storesOnly:['d2']});
  assert.equal(schedule('stores',limited).length,2);
  for(const mode of ['pilot','night'])assert.ok(schedule(mode,limited).every(s=>s.items.every(i=>i.id==='d1')));
  assert.equal(schedule('stores',sites({direct:['fake.komus.ru','www.dns-shop.ru.test']})).length,0);
  const active=sites({direct:['www.dns-shop.ru','www.komus.ru'],exclude:['d1']});
  assert.deepEqual(active.map(s=>s.id),['d2']);
  for(const mode of Object.keys(presets)){
    const planned=schedule(mode,active).flatMap(s=>s.items.map(i=>i.host));
    assert.ok(planned.length>0&&planned.every(h=>h==='www.komus.ru'));
  }
});
test('expanded public lists rotate through the full night and keep existing numbers',()=>{
  const direct=Array.from({length:105},(_,i)=>'d'+i+'.test');
  const personal=Array.from({length:105},(_,i)=>'p'+i+'.test');
  const all=sites({direct,personal,work:['w.test'],exclude:['d13','p2']});
  const each=schedule('night',all).flatMap(s=>s.items.map(i=>i.id));
  assert.equal(new Set(each).size,209);
  assert.ok(each.includes('d105')&&each.includes('p105')&&!each.includes('d13')&&!each.includes('p2'));
  assert.throws(()=>sites({work:direct}));
});
test('only root hostnames and isolated HTTPS checks',()=>{
  for(const value of ['a.test:80','https://a.test','abc@a.test','127.0.0.1','a.test/abc','a.test?key=b','a.test#key']){
    assert.throws(()=>sites({work:[value]}));
  }
  for(const c of ['http://a.test','https://u:pwd@a.test','https://a.test/?x=1'])
    assert.throws(()=>sites({direct:['b.test'],controls:{personal:c}}));
  assert.throws(()=>sites({work:['a.test'],personal:['a.test']}));
  const list=sites({work:['a.test'],personal:['y.test'],controls:{direct:'https://test.example/ip'}});
  const p={w1:'direct',p1:'personal',d0:'personal'};
  assert.deepEqual(allowed(list,p,false).map(q=>q.id),['p1']);
  assert.deepEqual(allowed(list,p,true).map(q=>q.id),['w1','p1']);
  assert.deepEqual(allowed(list,{...p,w1:'blocked'},true).map(q=>q.id),['p1']);
  const subset=sites({work:['a.test','b.test'],exclude:['w1']});
  assert.deepEqual(subset.map(x=>x.id),['w2']);
  assert.throws(()=>sites({work:['a.test'],exclude:['p1']}));
});
test('no inferred exit from stale, ambiguous, redirected or cached flows',()=>{
  const v={id:'w1',lane:'work',time:1000,end:1600,fake:'1234'};
  const f={id:'w1',via:'work',stamp:2000,fake:v.fake,proto:'tcp'};
  assert.equal(match(v,[f]).route,'match');
  assert.equal(match(v,[{...f,via:'personal'}]).route,'mismatch');
  assert.equal(match(v,[f,{...f,via:'personal'}]).route,'ambiguous');
  for(const delta of [{stamp:999},{stamp:4001},{fake:''},{via:''},{id:'w2'},{proto:'udp'}])
    assert.equal(match(v,[{...f,...delta}]).route,'unknown');
  assert.equal(match({...v,cached:true},[f]).route,'unknown');
  assert.equal(match({...v,otherHost:true},[f]).route,'unknown');
  assert.equal(match({...v,otherHost:true,firstFake:'1234',fake:'5678'},[f]).route,'match');
});
test('network failures, tool failures and HTTP errors stay separate',()=>{
  for(const [error,type] of Object.entries({NAVIGATION_FAILED:'tool',ERR_CONNECTION_RESET:'network',
    ERR_NAME_NOT_RESOLVED:'DNS',ERR_CERT_INVALID:'TLS',DOM_TIMEOUT:'page',TIMEOUT:'timeout',
    PROTECTION_UNKNOWN:'skipped',RATE_LIMITED:'skipped'}))assert.equal(category({error}),type);
  assert.equal(category({error:'LOAD_TIMEOUT',status:429}),'HTTP');
  assert.equal(p95(Array.from({length:20},(_,i)=>i+1)),19);
  assert.equal(p95([]),null);
});
const meta={mode:'pilot',sites:items.map(({id,lane})=>({id,lane,plan:lane,enabled:true})),cores:2,
  completed:true,start:10000,end:40000,duration:900000,planned:2};
test('CPU, recovery, counter resets and process restart',()=>{
  const samples=[50,58,1,3].map((dns,i)=>({time:meta.start+i*10000,
    summary:{dns,failed:0,denied:0,timeouts:0,stale:0,a:dns},
    state:{work:i===1?'Recovering':'Ready',personal:'Ready',direct:'Ready',protection:'active'},
    processes:[{pid:i<2?123:456,name:'service',clock:i*100,cpu:50*i,threads:2,handles:20,memory:4096,rss:2048}]}));
  const result=analyze(meta,[],samples,[],[]);
  assert.equal(result.summary.outages.length,1);
  assert.equal(result.summary.outages[0].seconds,10);
  assert.equal(result.summary.delta.dns,10);
  assert.equal(result.summary.resets,1);
  assert.equal(result.summary.processSummary[0].added,1);
  assert.deepEqual(result.processes.map(p=>p.cpu),[null,25,null,25]);
});
test('the journal preserves failures, repeat successes and FakeIP reuse',()=>{
  const v={time:10000,id:'w1',lane:'work',phase:'normal',fake:'hash',error:'TIMEOUT'};
  const result=analyze(meta,[v,{...v,time:16000,error:'',status:200},{...v,time:21000,id:'d2',lane:'direct'}],[],[],[]);
  assert.equal(result.summary.pages.recovered,1);
  assert.equal(result.summary.pages.ok,1);
  assert.equal(result.summary.crossRole,1);
  assert.equal(result.summary.total.known,0);
  assert.equal(result.summary.delta,null);
});
test('offline report, partial run and safe export',()=>{
  const a=analyze({...meta,completed:false,version:'</script><script>unexpected()'},[],[],[],[]);
  assert.ok(check(a).flags.length);
  const html=render(a);
  assert.ok(!html.includes('<script>unexpected()'));
  assert.ok(!html.includes('NaN'));
  assert.ok(!html.includes('Infinity'));
  assert.ok(html.includes('не завершён'));
  assert.ok(!html.includes('work1.test'));
  assert.equal(csv([{a:'=1',b:'hello;world'}],['a','b']),'\uFEFFa;b\r\n\'=1;"hello;world"\r\n');
});
test('full night volume, DNS and process counters, hourly comparison and offline graphs',()=>{
  const m={...meta,mode:'night',duration:presets.night,end:meta.start+presets.night};
  const visits=schedule('night',items).flatMap(slot=>slot.items.map(({lane,id})=>({
    lane,id,phase:slot.phase,slot:slot.offset,parallel:slot.items.length,time:m.start+slot.offset,
    status:200,response:slot.offset>=7*3600000?350:100,dom:400,load:500,error:''
  })));
  m.planned=visits.length;
  const samples=Array.from({length:2881},(_,i)=>({
    time:m.start+i*10000,state:{work:'Ready',personal:'Ready',direct:'Ready',protection:'active'},
    summary:{dns:i*2,failed:0,denied:0,timeouts:0,stale:0,a:i},
    lanes:{direct:{active:4,fail:10+i,seen:20+i}},
    processes:['service','mihomo','openvpn'].map((name,pid)=>({name,pid,clock:i*100,
      cpu:i*2,threads:2,handles:20,memory:4096,rss:2048}))
  }));
  const a=analyze(m,visits,samples,[],[]);
  assert.equal(a.summary.engine.direct.warnings,2880);
  assert.equal(a.summary.delta.dns,5760);
  assert.equal(a.summary.duration,28800);
  assert.equal(a.summary.pages.success,100);
  assert.ok(check(a).flags.some(s=>s.includes('30 %')));
  const html=render(a);
  assert.ok(html.includes('08:00:00') && html.includes('<svg'));
  assert.ok(!html.includes('NaN') && !html.includes('Infinity'));
});
