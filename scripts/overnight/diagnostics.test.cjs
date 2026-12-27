'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {stages,stageSummary,warnings,addressMap,resourceStats,inspect}=require('./diagnostics.cjs');
const {networkLog,fakeIP}=require('./network.cjs');
const {schedule}=require('./plan.cjs');
const {analyze}=require('./metrics.cjs');
const {render,build}=require('./report.cjs');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');

test('first DNS, TCP and TLS are distinct from final HTTP and page load',()=>{
  const visit={status:403,dom:125,load:150,trace:{first:{status:302,dns:0,tcp:1,tls:60,https:true,secure:true}}};
  assert.deepEqual(stages(visit),{dns:'ok',tcp:'ok',tls:'ok',http:'failed',load:'failed'});
  const data=[visit,...[{cached:true},{reused:true},{error:'ERR_NAME_NOT_RESOLVED'},
    {error:'ERR_CERT_DATE_INVALID'},{error:'ERR_CONNECTION_REFUSED'}].map(first=>({
      status:first.error?undefined:200,dom:80,load:first.cached?95:null,trace:{first}}))];
  const s=stageSummary(data.map(v=>({...v,stages:stages(v)})));
  assert.deepEqual([s.dns.ok,s.dns.fail,s.dns.reuse,s.dns.cache,s.dns.unknown],[1,1,1,1,2]);
  assert.equal(s.dns.rate,50);
  assert.equal(s.tcp.denom,3);
  assert.equal(s.tls.denom,2);
  assert.equal(s.http.denom,6);
  assert.equal(s.http.ok,2);
  assert.equal(s.load.ok,1);
  assert.equal(stageSummary([]).dns.rate,null);
});

test('CDP redirect preserves initial domain, separates waiting for headers from a stalled body',()=>{
  let t=10;
  const seen=[];
  const log=networkLog({},s=>s.split('.')[0],()=> 'token',(...a)=>seen.push(a),()=>t);
  const event=(type,id,data)=>log.receive('Network.'+type,{requestId:id,...data},'top');
  const request=(id,type,domain,redirectResponse)=>event('requestWillBeSent',id,
    {type,frameId:'top',request:{url:'https://'+domain+'.example/private/info.js?session=sensitive'},redirectResponse});
  request('doc','Document','main');
  t+=10;
  request('doc','Document','next',{status:301,remoteIPAddress:'198.18.1.1',
    timing:{dnsStart:0,dnsEnd:1,connectStart:1,sslStart:3,sslEnd:7,connectEnd:8}});
  event('responseReceived','doc',{response:{status:200,remoteIPAddress:'198.19.1.1'}});
  event('loadingFinished','doc');
  request('a','Script','script');
  event('responseReceived','a',{response:{status:200}});
  event('dataReceived','a',{dataLength:230});
  request('b','Image','image');
  t+=3050;
  request('c','XHR','background');
  const trace=log.result('LOAD_TIMEOUT');
  assert.equal(trace.first.host,'main');
  assert.deepEqual([trace.first.dns,trace.first.tcp,trace.first.tls],[1,2,4]);
  assert.deepEqual(seen.map(a=>a[0]),['main','next']);
  assert.doesNotMatch(JSON.stringify(trace),/private|sensitive|198\.18/);
  const v={trace,error:'LOAD_TIMEOUT',id:'w1',time:1000};
  const r=resourceStats([v]);
  assert.equal(r.totals.suspects,2);
  assert.equal(r.totals.pending,3);
  assert.deepEqual(r.items.map(a=>a.stage),['body','headers','headers']);
  assert.equal(r.items[0].bytes,230);
  assert.equal(resourceStats([{...v,error:''}]).totals.suspects,0);
  const success={...v,time:5000,error:'',stages:{load:'ok'}};
  assert.equal(resourceStats([v,success]).totals.alsoPendingOnSuccess,2);
  assert.equal(resourceStats([v,{...success,id:'w2'}]).totals.alsoPendingOnSuccess,0);
  const events=[{host:'image',utc:new Date(4500).toISOString(),reason:'match'},
    {host:'image',utc:new Date(20000).toISOString(),reason:'late'}];
  const linked=resourceStats([{...v,end:5000}],events).items;
  assert.equal(linked[0].warning,'');
  assert.equal(linked[1].warning,'match');
});

test('warning deltas ignore prior history, repeated snapshots and changed order',()=>{
  const a={key:'a',session:1,first:'2026-01-01 09:00:00.000 UTC',reason:'DNS · нет IP-адреса',tcp:5,udp:1};
  const b={...a,key:'b',first:'2026-01-01 10:00:01.000 UTC',tcp:1,udp:2};
  const start=Date.parse('2026-01-01T10:00:00Z');
  const meta={start,dialBaseline:[a],watchBefore:'1'};
  const s=(sec,dial,count)=>({time:start+sec*1000,summary:{dial},
    problems:[{id:'r1',via:'work',reason:a.reason,count}]});
  const c={...a,tcp:7};
  const w=warnings(meta,[s(0,[a],3),s(10,[b,c],4),s(20,[c,b,{...a,key:'old'}],4)]);
  assert.deepEqual([w.tcp,w.udp,w.named,w.byReason.length],[3,2,1,1]);
});

test('DNS groups expose increments, not previous rankings, lane keys or untrusted strings',()=>{
  const start=Date.parse('2026-01-01T10:00:00Z');
  const old={session:1,key:'sensitive',reason:'DNS · нет IP-адреса',first:'2026-01-01 09:59:54.000 UTC',
    tcp:3,udp:1,domains:'2',repeats:'2',unattributed:'0',by_domain:'1:3'};
  const first={...old,key:'second',first:'2026-01-01 10:00:02.000 UTC',by_domain:'2:2,1:2'};
  const next={...first,tcp:4,udp:2,repeats:'3',unattributed:'1',by_domain:'2:3,1:2'};
  const previous={...old,tcp:4,repeats:'3',by_domain:'1:4'};
  const invalid={...first,key:'third',by_domain:'secret.example'};
  const legacy={...first,key:'fourth',domains:null,repeats:null,unattributed:null};
  const series=[[previous,first],[next,previous],[next,invalid,legacy]];
  const w=warnings({start,dialBaseline:[old]},series.map((dial,i)=>({time:start+(i+1)*10000,summary:{dial}})));
  assert.deepEqual(w.dnsGroups.map(x=>[x.domains,x.repeats,x.unattributed,x.by_domain]),
    [[0,1,0,''],[2,3,1,'2:3,1:2'],[2,2,0,'']]);
  assert.doesNotMatch(JSON.stringify(w),/sensitive|secret\.example/);
});

test('store access, network evidence and document success are independent',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'overnight-shop-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const visits=[
    {status:200,store:'verification',error:'STORE_VERIFICATION'},
    {status:401,store:'access',error:'HTTP_401'},
    {status:503,store:'unknown',error:'HTTP_503'},
    {status:200,store:'store',storeFirstStatus:401},
    {status:200,store:'unknown',error:'STORE_UNKNOWN',cached:true},
    {status:200,store:'secret.example',storeFirstStatus:'secret.example',cached:true},
    {status:200,load:null,error:'LOAD_TIMEOUT'},
    {error:'BROWSER_ERROR'},
    {error:'ERR_NAME_NOT_RESOLVED'},
    {error:'RATE_LIMITED'},
    {error:'STOPPED',status:503}
  ].map((v,i)=>({id:'d2',time:10001+i,lane:'direct',phase:'normal',...(v.status?{dom:15,load:30,cached:false}:{}),...v}));
  const meta={revision:4,mode:'pilot',duration:900000,planned:visits.length,browserMode:'window',
    sites:[{id:'d2',lane:'direct',enabled:true,store:true}],start:10000,end:20000};
  fs.writeFileSync(path.join(dir,'run.json'),JSON.stringify(meta));
  fs.writeFileSync(path.join(dir,'visits.jsonl'),visits.map(v=>JSON.stringify(v)+'\n').join(''));
  fs.writeFileSync(path.join(dir,'events.jsonl'),JSON.stringify({time:10002,code:'BROWSER_RESTART'})+'\n');
  const s=build(dir);
  assert.deepEqual([s.pages.tries,s.pages.skipped,s.pages.replies,s.pages.http,s.pages.loaded,s.pages.ok],[9,2,7,5,4,1]);
  assert.equal(s.pages.recovered,1);
  assert.deepEqual(s.pages.network,{response:5,failed:1,cache:2,unknown:1,rate:83.333});
  assert.deepEqual(s.stores,{tries:9,skipped:2,store:1,verification:1,access:1,login:0,unknown:2,unchecked:4,rate:11.111});
  assert.deepEqual(s.byStore.d2,s.stores);
  assert.equal(s.byError.HTTP_503,1);
  assert.equal(s.byError.STORE_UNCHECKED,1);
  const read=file=>fs.readFileSync(path.join(dir,file),'utf8');
  const html=read('report.html');
  assert.match(html,/Обычное окно Chrome/);
  assert.match(html,/Перезапусков браузера — 1/);
  assert.match(html,/HTTP 503 × 1/);
  assert.match(html,/401 → 200/);
  assert.match(html,/Доступ ограничен/);
  assert.match(read('visits.csv'),/;response;401;store/);
  assert.match(read('stages.csv'),/;response;;verification/);
  for(const name of ['report.html','visits.csv','stages.csv','summary.json'])
    assert.doesNotMatch(read(name),/secret\.example|NaN|Infinity/);
});

test('redirect response differs from the final result and missing evidence never implies success',()=>{
  const site={id:'d1',lane:'direct',enabled:true,store:true};
  const meta={mode:'pilot',sites:[site],start:10,end:1000,planned:3};
  const redirect={id:'d1',lane:'direct',time:20,error:'ERR_CONNECTION_RESET',otherHost:true,
    trace:{first:{status:301,cached:false}}};
  const blocked={id:'d1',lane:'direct',time:200,error:'HTTP_429',status:429};
  const skip={id:'d1',lane:'direct',time:300,error:'RATE_LIMITED'};
  const a=analyze(meta,[redirect,blocked,skip],[],[],[]);
  assert.deepEqual(a.summary.pages.network,{response:1,failed:0,cache:0,unknown:1,rate:100});
  assert.equal(a.summary.pages.replies,1);
  assert.equal(a.summary.stores.unchecked,2);
  assert.equal(a.summary.stores.skipped,1);
  assert.equal(a.summary.stores.rate,0);
  const none=analyze(meta,[skip],[],[],[]);
  assert.equal(none.summary.stores.rate,null);
  assert.equal(none.summary.pages.network.rate,null);
});

test('shared real IPv4 is separate from sharing a FakeIP, including resource hosts',()=>{
  assert.equal(fakeIP('198.19.255.255'),true);
  assert.equal(fakeIP('198.20.1.1'),false);
  assert.equal(fakeIP('198.18.0.999'),false);
  const m=addressMap({sites:[{id:'w1'},{id:'w2'}]},[
    {id:'w1',kind:'real',token:'A'},{id:'w2',kind:'real',token:'A'},{id:'w2',kind:'real',token:'A'},
    {id:'w1',kind:'fake',token:'B'},{id:'w2',kind:'fake',token:'C'},{id:'r1',kind:'fake',token:'B'}
  ],[{id:'w1',trace:{hosts:['r1']}}],[]);
  assert.equal(m.real.sharedMain,1);
  assert.equal(m.fake.sharedMain,0);
  assert.deepEqual(m.fake.shared[0].ids,['w1','r1']);
  assert.deepEqual(m.fake.shared[0].pages,['w1']);
});

test('public HTML contains diagnostics but excludes the private address dictionary',()=>{
  const meta={revision:3,mode:'pilot',duration:900000,planned:1,sites:[{id:'d1',lane:'direct',enabled:true}],start:10000,end:20000,localAddresses:true};
  const a=analyze(meta,[{id:'d1',lane:'direct',phase:'normal',time:10000,status:200,dom:10,load:20}],[],[],[]);
  a.detail=inspect(a,[{id:'d1',kind:'real',token:'abcdef'}],[]);
  a.privateMap={names:new Map([['d1','secret.example']]),ips:new Map([['abcdef','192.0.2.1']])};
  const html=render(a);
  assert.match(html,/private-addresses.html/);
  assert.match(html,/Полная загрузка/);
  assert.doesNotMatch(html,/Доступ к витринам магазинов/);
  assert.doesNotMatch(html,/secret\.example|192\.0\.2\.1|NaN|Infinity/);
});

test('phase boundaries preserve full page budgets',()=>{
  for(const mode of ['pilot','night']){
    const slots=schedule(mode,[{id:'d1',lane:'direct',host:'a.example'}]);
    assert.ok(slots.length>0&&slots.every(s=>s.limit===11500));
  }
});

test('regeneration isolates private names, marks suspects and exports warning increments',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'overnight-report-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  function write(name,row){fs.writeFileSync(path.join(dir,name),JSON.stringify(row)+'\n')}
  const meta={revision:3,mode:'pilot',duration:900000,planned:1,sites:[{id:'d1',lane:'direct',enabled:true}],
    start:10000,end:20000,localAddresses:true};
  write('run.json',meta);
  write('visits.jsonl',{id:'d1',lane:'direct',phase:'normal',time:10001,status:200,dom:10,error:'LOAD_TIMEOUT',
    trace:{hosts:['d1','r2'],counts:{started:1,pending:1},resources:[{host:'r2',type:'Script',key:'test',
      ms:6500,stage:'headers',outcome:'pending'}]}});
  write('samples.jsonl',{time:19000,summary:{dial:[{reason:'DNS · нет IP-адреса',session:1,key:'abc',
    first:'1970-01-01 00:00:15.000 UTC',tcp:1,udp:0}]}});
  write('addresses.jsonl',{id:'d1',token:'abc',kind:'fake',source:'browser'});
  write('private-names.jsonl',{id:'d1',host:'secret.example'});
  write('private-ips.jsonl',{token:'abc',ip:'198.18.1.1'});
  const summary=build(dir);
  assert.equal(summary.diagnostics.resources.suspects,1);
  assert.equal(summary.diagnostics.warnings.tcp,1);
  const contents=file=>fs.readFileSync(path.join(dir,file),'utf8');
  for(const file of fs.readdirSync(dir).filter(f=>!f.startsWith('private-'))){
    assert.doesNotMatch(contents(file),/secret\.example|198\.18\.1\.1/);
  }
  assert.match(contents('private-addresses.html'),/secret\.example/);
  assert.match(contents('private-addresses.html'),/198\.18\.1\.1/);
  assert.match(contents('private-addresses.html'),/LOAD_TIMEOUT/);
  assert.match(contents('resources.csv'),/pending;headers;true/);
  assert.match(contents('warnings.csv'),/нет IP-адреса;1;0/);
});
