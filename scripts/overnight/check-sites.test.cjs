'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {candidates,outcome}=require('./check-sites.cjs');

test('public checks merge ranks, preserve aliases and never add private, control or excluded targets',()=>{
  const config={direct:['www.one.test','old.test','www.dns-shop.ru'],personal:['two.test'],
    work:['office.test'],controls:{personal:'https://ip.test/check'},exclude:['d2']};
  const extra=[{host:'one.test',ru:1},{host:'www.one.test',world:2},{host:'ozon.ru',ru:6},
    ...['www.office.test','in.office.test','www.old.test','cdn.old.test','www.ip.test','dns-shop.ru','ads.dns-shop.ru'].map(host=>({host}))];
  assert.deepEqual(candidates(config,extra),[
    {host:'www.one.test',id:'c1',ru:1,world:2},{host:'two.test',id:'c2'},
    {host:'www.ozon.ru',id:'c3',ru:6}
  ]);
  for(const host of ['127.0.0.1','a.local','a.lan','http://a.test','user@a.test','a.test/?x=1'])
    assert.throws(()=>candidates(config,[{host}]));
});

test('the public list requires a completed page with content or a confirmed storefront',()=>{
  const good={status:200,load:40,dom:10,page:'open',error:''};
  for(const [delta,want] of [[{},'open'],[{page:undefined,store:'store'},'open'],
    [{status:403,error:'HTTP_403'},'denied'],[{status:503},'http'],[{page:'access'},'denied'],
    [{page:'verification'},'verification'],[{page:'login'},'login'],[{page:'empty'},'empty'],
    [{page:undefined},'unknown'],[{load:undefined},'unknown'],[{dom:undefined},'unknown'],
    [{error:'LOAD_TIMEOUT'},'timeout'],[{error:'ERR_CONNECTION_RESET'},'network'],
    [{error:'BROWSER_ERROR'},'tool']]){
    assert.equal(outcome({...good,...delta}),want);
  }
});
