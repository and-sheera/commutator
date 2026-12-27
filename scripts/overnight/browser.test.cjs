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
