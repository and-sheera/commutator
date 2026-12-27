// Local server only. Never read the operator's sites, service, or history.
'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const {once}=require('node:events');
const {launch}=require('./browser.cjs');
test('parallel pages, delayed headers, HTTP errors, deadline and cancellation',{timeout:35000},async t=>{
  const server=http.createServer((req,res)=>{
    const send=(status)=>{res.writeHead(status,{'Content-Type':'text/html'});res.end('<title>local</title>')};
    if(req.url==='/slow')setTimeout(()=>send(200),3350);
    else if(req.url==='/asset'){res.writeHead(200,{'Content-Type':'text/html'});res.end('<img src="/stall?secret=test-secret">')}
    else if(req.url==='/reject')send(403);
    else if(req.url==='/redirect'){res.writeHead(302,{Location:'/ok'});res.end()}
    else if(!req.url.startsWith('/stall'))send(200);
  });
  server.listen(0,'127.0.0.1');
  t.after(()=>{server.closeAllConnections();server.close()});
  await once(server,'listening');
  const controller=new AbortController();
  const b=await launch(controller.signal,true);
  t.after(()=>b.close());
  function open(id,limit=9000){
    return b.visit({id,host:'127.0.0.1',url:'http://127.0.0.1:'+server.address().port+'/'+id,lane:'direct'},limit);
  }
  const [delayed,denied,timeout,redirect,...others]=await Promise.all([
    open('slow'),open('reject'),open('stall',1800),open('redirect'),
    ...Array.from({length:6},(_,i)=>open('ok'+i))]);
  assert.equal(delayed.error,'');
  assert.ok(delayed.response>=3200);
  assert.equal(denied.error,'HTTP_403');
  assert.equal(timeout.error,'TIMEOUT');
  assert.equal(redirect.status,200);
  assert.equal(redirect.redirects,1);
  assert.equal(redirect.trace.first.status,302);
  assert.equal(denied.trace.first.status,403);
  const asset=await open('asset',1500);
  assert.equal(asset.error,'LOAD_TIMEOUT');
  assert.ok(asset.trace.resources.some(r=>r.type==='Image' && r.outcome==='pending' && r.stage==='headers'));
  assert.ok(!JSON.stringify(asset.trace).includes('test-secret'));
  assert.ok(others.every(x=>x.status===200 && !x.error && x.dom>=0));
  const pending=open('stall');
  setTimeout(()=>controller.abort(),350);
  assert.equal((await pending).error,'STOPPED');
});

test('store visits on isolated loopback origins',{timeout:35000},async t=>{
  const controller=new AbortController();
  const catalog='<button>Каталог</button>';
  const store=catalog+'<a href="/basket">Корзина</a>';
  const verify='<h1>Подтвердите, что вы не робот</h1>';
  const access='<h1>Доступ ограничен</h1>';
  const send=(res,status,body)=>{
    res.writeHead(status,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});
    res.end('<!doctype html><title>store-private-title</title><body>'+body+'</body>');
  };
  async function listen(host,handle){
    const server=http.createServer(handle);
    server.listen(0,host);
    t.after(()=>{server.closeAllConnections();server.close()});
    await once(server,'listening');
    return 'http://'+host+':'+server.address().port;
  }
  let redirects=0;
  const other=await listen('127.0.0.2',(_,res)=>{redirects++;send(res,200,store)});
  const origin=await listen('127.0.0.1',(req,res)=>{
    switch(req.url){
      case '/catalog':return send(res,200,store);
      case '/search':return send(res,200,catalog+'<input type="search" aria-label="Поиск">');
      case '/challenge':return send(res,200,verify+store);
      case '/access':return send(res,200,access);
      case '/plain':return send(res,200,'<button>Поиск</button><main>Открытая страница</main>');
      case '/login':return send(res,200,'<script>document.title="Sign in to your account"</script><div>Enter credentials</div>');
      case '/empty':return send(res,200,'');
      case '/denied':return send(res,401,access);
      case '/placeholder':return send(res,200,'<h1>Интернет-магазин</h1><p>Каталог и корзина</p>');
      case '/hidden':return send(res,200,catalog+'<div hidden>'+store+'</div>');
      case '/repeat':return send(res,200,catalog+catalog);
      case '/retry':return send(res,503,verify+
        '<script>addEventListener("load",()=>setTimeout(()=>location.replace("/catalog"),150))</script>');
      case '/away':res.writeHead(302,{Location:other+'/catalog?private-query=yes'});return res.end();
      case '/cancel':
        send(res,200,verify);
        setTimeout(()=>controller.abort(),400);
        return;
      default:res.writeHead(204);res.end();
    }
  });
  const b=await launch(controller.signal,true);
  t.after(()=>b.close());
  const open=(id,limit=4500)=>b.visit({id,host:'127.0.0.1',url:origin+'/'+id,lane:'direct',store:true},limit);

  await t.test('public site checks require content and reject barriers even after HTTP 200',async()=>{
    const names=['plain','login','challenge','access','empty'];
    const rows=await Promise.all(names.map(id=>b.visit({
      id,host:'127.0.0.1',url:origin+'/'+id,lane:'direct',inspect:true
    },6500)));
    assert.deepEqual(rows.map(r=>r.page),['open','login','verification','access','empty']);
    assert.doesNotMatch(JSON.stringify(rows),/Открытая|credentials|Sign in|account|private-title/);
  });
  await t.test('visible controls, verification, denial, hidden and duplicate signals',async()=>{
    const expected=[
      ['catalog','store',''],['search','store',''],
      ['challenge','verification','STORE_VERIFICATION'],['access','access','STORE_ACCESS'],
      ['denied','access','HTTP_401'],['placeholder','unknown','STORE_UNKNOWN'],
      ['hidden','unknown','STORE_UNKNOWN'],['repeat','unknown','STORE_UNKNOWN']
    ];
    const rows=await Promise.all(expected.map(([id])=>open(id)));
    for(const [i,row] of rows.entries()){
      const [id,kind,error]=expected[i],status=id==='denied'?401:200;
      assert.deepEqual([row.status,row.storeFirstStatus,row.store,row.error],[status,status,kind,error],id);
      assert.ok(row.dom>=0&&row.load>=row.dom,id);
      assert.ok(row.end-row.time<row.limit+1500,id);
      assert.doesNotMatch(JSON.stringify(row),/store-private-title|Каталог|Корзина|робот|Доступ ограничен/);
    }
  });
  await t.test('JS navigation may resolve a challenge, an unrelated host cannot confirm a store',async()=>{
    const [retry,away]=await Promise.all([open('retry',6500),open('away')]);
    assert.deepEqual([retry.trace.first.status,retry.storeFirstStatus,retry.status,retry.store,retry.error],
      [503,503,200,'store','']);
    assert.deepEqual([away.trace.first.status,away.status,away.otherHost,away.store,away.error],
      [302,200,true,'unknown','STORE_UNKNOWN']);
    assert.doesNotMatch(JSON.stringify(away),/private-query|127\.0\.0\.2/);
  });
  await t.test('a blocked destination does not receive a redirect',async()=>{
    const before=redirects;
    const row=await b.visit({id:'away',host:'127.0.0.1',url:origin+'/away',lane:'direct',
      inspect:true,blocked:[new URL(other).host]},4000);
    assert.notEqual(row.page,'open');
    assert.equal(redirects,before);
  });
  await t.test('cancellation interrupts verification before its deadline',async()=>{
    const row=await open('cancel',9000);
    assert.equal(row.error,'STOPPED');
    assert.ok(row.end-row.time<row.limit);
  });
});
