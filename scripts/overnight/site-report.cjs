'use strict';
const fs=require('node:fs'),path=require('node:path');
const {csv,iso}=require('./metrics.cjs');
const lanes={direct:'Напрямую',personal:'Личный',work:'Работа',blocked:'Заблокировано',unknown:'Не определено'};
const outcomes={open:'Открылся',denied:'Доступ ограничен',verification:'Проверка посетителя',login:'Вход в аккаунт',
  http:'Ошибка HTTP',timeout:'Тайм-аут',network:'Сетевая ошибка',empty:'Пустая страница',
  unknown:'Не подтверждено',skipped:'Пропущен',tool:'Ошибка проверки'};
const esc=v=>String(v??'—').replace(/[<>"'&]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const rank=n=>Number.isSafeInteger(n)&&n>0?n:undefined;
function clean(r){
  // The local inventory includes public hostnames only. Never copy raw visit objects into either file.
  return {
    host:typeof r.host==='string'&&r.host.length<=253&&/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(r.host)?r.host:'',
    lane:typeof r.lane==='string'&&Object.hasOwn(lanes,r.lane)?r.lane:'',
    result:typeof r.result==='string'&&Object.hasOwn(outcomes,r.result)?r.result:'unknown',
    status:Number.isInteger(r.status)&&r.status>=100&&r.status<=599?r.status:undefined,
    load:Number.isFinite(r.load)&&r.load>=0?Math.round(r.load):undefined,
    siteId:typeof r.siteId==='string'&&/^[dp][1-9]\d{0,2}$/.test(r.siteId)?r.siteId:undefined,
    error:typeof r.error==='string'&&/^[A-Z][A-Z_0-9]{0,80}$/.test(r.error)?r.error:undefined,
    ru:rank(r.ru),world:rank(r.world),selected:typeof r.selected==='boolean'?r.selected:undefined,
    utc:Number.isFinite(r.time)&&Math.abs(r.time)<=8640000000000000?iso(r.time):undefined
  };
}
function writeReport(dir,rows){
  const sites=rows.map(clean);
  const optional=['ru','world','siteId','selected'].filter(k=>sites.some(s=>s[k]!=null));
  const selected=optional.includes('selected');
  const fields=['host','lane','result','status','load',...optional,'error','utc'];
  fs.writeFileSync(path.join(dir,'private-sites.csv'),csv(sites,fields));
  const titles={host:'Сайт',lane:'План',result:'Результат',status:'HTTP',load:'Загрузка, мс',
    ru:'Место в РФ',world:'В мире',siteId:'Номер',selected:'В прогоне',error:'Код',utc:'Местное время'};
  const date=new Intl.DateTimeFormat('ru-RU',{dateStyle:'short',timeStyle:'medium'});
  const table=sites.map(s=>{
    const lane=s.lane||'unknown',choice=s.selected==null?'':s.selected?'Да':'Нет';
    const style=s.result==='open'?'ok':s.result==='skipped'?'':'fault';
    const label={lane:lanes[lane],result:outcomes[s.result],selected:choice||'—',utc:s.utc&&date.format(new Date(s.utc))};
    return '<tr data-id="'+(s.siteId||'')+'" data-lane="'+lane+'" data-result="'+s.result+'" data-selected="'+choice+'">'+fields.map(k=>
      '<td'+(k==='result'?' class="'+style+'"':'')+'>'+esc(label[k]??s[k]??'—')+'</td>').join('')+'</tr>';
  }).join('');
  const filter=(key,title,options)=>'<select aria-label="'+title+'" data-key="'+key+'"><option value="">'+title+'</option>'+
    Object.entries(options).map(([v,name])=>{
      const count=sites.filter(s=>String(s[key]||'unknown')===v).length;
      return count?'<option value="'+esc(v)+'">'+esc(name)+' · '+count+'</option>':'';
    }).join('')+'</select>';
  const card=(title,value)=>'<div class="card"><span>'+title+'</span><b>'+value+'</b></div>';
  const ratio=rs=>rs.filter(r=>r.result==='open').length+' / '+rs.length;
  const style=fs.readFileSync(path.join(__dirname,'report.css'),'utf8');
  const html=`<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Разовая проверка сайтов</title>
<style>${style}
main{padding-top:20px}input{font:inherit;font-size:14px;padding:7px 12px;border:1px solid #becfd9;border-radius:7px}
.wrap{max-height:68vh}td,th{padding:9px}td:nth-child(3),th:nth-child(3){text-align:left}
@media print{.wrap{max-height:none}td,th{padding:3px}}
</style></head><body><header><div class="shell">
<div class="top"><span class="brand">КОММУТАТОР</span><span>Локальный отчёт с именами сайтов</span></div>
<h1>Разовая проверка сайтов</h1><p>Открытие главных страниц без входа в аккаунт. Направление выбрано по имени сайта. Фактический маршрут здесь не проверяется.</p>
</div></header><main><div class="grid">
${card('Открылись / всего в списке',ratio(sites))}
${card('Напрямую · открылись / всего',ratio(sites.filter(s=>s.lane==='direct')))}
${card('Личный · открылись / всего',ratio(sites.filter(s=>s.lane==='personal')))}
${selected?card('Включены в прогон',sites.filter(s=>s.selected).length):card('Пропущены',sites.filter(s=>s.result==='skipped').length)}
</div><section><div class="heading"><h2>Результаты по сайтам</h2><span id="count" aria-live="polite"></span></div>
<div class="controls"><input type="search" placeholder="Домен или номер" aria-label="Поиск по домену или номеру">
${filter('lane','Все направления',lanes)}${filter('result','Все результаты',outcomes)}
${selected?'<select aria-label="Участие в прогоне" data-key="selected"><option value="">Весь список</option><option value="Да">Включены в прогон</option><option value="Нет">Вне прогона</option></select>':''}
<button type="button">Сбросить</button></div>
<div class="wrap"><table><thead><tr>${fields.map(k=>'<th>'+titles[k]+'</th>').join('')}</tr></thead><tbody>${table}</tbody></table></div>
<p class="note">Загрузка измерена до события load. Успех требует HTTP 2xx, готового документа и признаков содержимого. Автоматическая оценка может ошибаться. Пропущенные сайты входят в общее количество.</p>
</section></main>
<script>
const search=document.querySelector('input'),filters=[...document.querySelectorAll('select')],rows=document.querySelectorAll('tbody tr');
function update(){
  const query=search.value.trim().toLowerCase();
  let visible=0;
  for(const row of rows){
    row.hidden=(!row.cells[0].textContent.toLowerCase().includes(query)&&row.dataset.id!==query)||
      filters.some(f=>f.value&&row.dataset[f.dataset.key]!==f.value);
    if(!row.hidden)visible++;
  }
  document.getElementById('count').textContent='Показано '+visible+' из '+rows.length;
}
search.oninput=update;
for(const f of filters)f.onchange=update;
document.querySelector('button').onclick=()=>{search.value='';for(const f of filters)f.value='';update()};
update();
</script></body></html>`;
  fs.writeFileSync(path.join(dir,'private-sites.html'),html);
}
module.exports={writeReport};
