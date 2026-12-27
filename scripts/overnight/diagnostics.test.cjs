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
