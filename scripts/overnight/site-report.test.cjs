'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {writeReport}=require('./site-report.cjs');

function render(t,rows){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'commutator-sites-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  writeReport(dir,rows);
  const read=ext=>fs.readFileSync(path.join(dir,'private-sites.'+ext),'utf8');
  return {html:read('html'),csv:read('csv')};
}
test('one-off public inventory separates HTTP from the final outcome and includes optional rankings',t=>{
  const {html,csv}=render(t,[
    {host:'example.org',lane:'direct',status:200,result:'open',load:505,ru:8,selected:true,time:0},
    {host:'example.net',lane:'personal',status:200,result:'verification',load:200,world:1,selected:false,time:0},
    {host:'example.com',lane:'blocked',result:'skipped',error:'LANE_UNAVAILABLE',selected:false,time:0}
  ]);
  assert.match(csv,/example.org;direct;open;200;505;8;;true;;1970-01-01T00:00:00.000Z/);
  assert.match(csv,/example.net;personal;verification;200;200;;1;false;/);
  assert.match(html,/Разовая проверка сайтов/);
  assert.match(html,/<b>1 \/ 3<\/b>/);
  assert.match(html,/Включены в прогон<\/span><b>1<\/b>/);
  assert.match(html,/data-lane="personal" data-result="verification" data-selected="Нет"/);
  assert.match(html,/Проверка посетителя<\/td><td>200/);
  assert.match(html,/type="search"/);
  assert.doesNotMatch(html,/\b(?:src|href)=|@import/);
});
test('public inventory omits private fields, rejects injected markup and hides absent columns',t=>{
  const {html,csv}=render(t,[{host:'=HYPERLINK("https://secret.test")',lane:'__proto__',result:'<img onerror=alert()>',
    error:'</script><script>secret()</script>',url:'https://secret.test',ip:'10.0.0.1',selected:'yes',world:-1}]);
  assert.doesNotMatch(html+csv,/secret|HYPERLINK|onerror|__proto__|10\.0\.0\.1/);
  assert.doesNotMatch(html,/В прогоне|Включены в прогон|Место в РФ|В мире|Участие в прогоне/);
  assert.match(csv,/host;lane;result;status;load;error;utc\r\n;;unknown;/);
});
