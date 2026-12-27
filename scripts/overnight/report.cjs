'use strict';
const detailed=require('./detail-report.cjs');
const fs=require('node:fs'),path=require('node:path');
const {round,mean,sum,p95,max,stats,group,read,exportData,resultCode}=require('./metrics.cjs');
const {lanes}=require('./plan.cjs');
const title={work:'Работа',direct:'Напрямую',personal:'Личный',protection:'Защита',normal:'Обычный',active:'Активный',peak:'Пиковый',idle:'Простой',
  service:'Служба',mihomo:'Mihomo',openvpn:'OpenVPN',Commutator:'Клиент',CommutatorDesktop:'Интерфейс',
  ok:'Успех',skipped:'Пропуск',tool:'Инструмент',page:'Загрузка',control:'Контроль IP',timeout:'Тайм-аут',network:'Сеть',other:'Прочее',
  store:'Витрина'};
const storeText={store:'Подтверждена',verification:'Проверка',access:'Доступ ограничен',login:'Требуется вход',unknown:'Не подтверждена'};
const palette={work:'#1665b5',direct:'#07806f',personal:'#9c55c1',service:'#1665b5',mihomo:'#07806f',openvpn:'#cd6621',Commutator:'#9c55c1',CommutatorDesktop:'#596f81'};
const esc=v=>String(v??'').replace(/[<>"'&]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=(n,d=1)=>Number.isFinite(n)?Number(n.toFixed(d)).toLocaleString('ru-RU',{maximumFractionDigits:d}):'—';
const pct=n=>Number.isFinite(n)?fmt(n,2)+' %':'—';
const delta=n=>(n>0?'+':'')+fmt(n);
const bad=n=>n?'<span class="fault">'+fmt(n)+'</span>':fmt(n);
const name=k=>title[k]||k||'—';
const label=k=>'<span class="dot" style="background:'+(palette[k]||'#668294')+'"></span>'+esc(name(k));
const duration=seconds=>[Math.floor(seconds/3600),Math.floor(seconds%3600/60),Math.floor(seconds%60)].map(n=>String(n).padStart(2,'0')).join(':');
const time=t=>new Date(t).toLocaleTimeString('ru-RU',{hour12:false});
const date=t=>new Date(t).toLocaleString('ru-RU',{hour12:false});
function table(header,rows,attrs=''){
  return '<div class="wrap '+attrs+'"><table><thead><tr>'+header.split('|').map(h=>'<th>'+esc(h)+'</th>').join('')+
    '</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map(c=>'<td>'+c+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>';
}
function serialize(v){return JSON.stringify(v).replaceAll('<','\\u003c')}
function plot(caption,lines,start,end,unit=''){
  const width=460,height=135,left=55,top=14;
  const peak=Math.max(1,...lines.map(l=>max(l.data.map(p=>p[1]))||0));
  const span=Math.max(1,end-start);
  const x=t=>round(left+Math.min(1,Math.max(0,(t-start)/span))*width);
  const y=v=>round(top+height*(1-v/peak));
  let svg='';
  for(let i=0;i<4;i++){
    const v=peak*i/3;
    svg+='<line x1="'+left+'" x2="515" y1="'+y(v)+'" y2="'+y(v)+'" stroke="#dce5eb"/><text x="49" y="'+(y(v)+4)+'" text-anchor="end">'+fmt(v,peak<5?2:1)+'</text>';
  }
  for(let i=0;i<=4;i++){
    const t=start+span*i/4;
    svg+='<text x="'+x(t)+'" y="170" text-anchor="'+(i===0?'start':i===4?'end':'middle')+'">'+time(t)+'</text>';
  }
  for(const l of lines){
    let pen=false,points='',dots='';
    const stride=Math.max(1,Math.ceil(l.data.length/65));
    l.data.forEach(([t,v],i)=>{
      if(!Number.isFinite(v)){pen=false;return}
      points+=(pen?'L':'M')+x(t)+' '+y(v);pen=true;
      if(i%stride===0)dots+='<circle cx="'+x(t)+'" cy="'+y(v)+'" r="2.6" fill="'+l.color+'"><title>'+esc(l.text)+' · '+time(t)+' · '+fmt(v,2)+' '+esc(unit)+'</title></circle>';
    });
    svg+='<path d="'+points+'" fill="none" stroke="'+l.color+'" stroke-width="2" stroke-linejoin="round"/>'+dots;
  }
  return '<div class="plot"><h3>'+esc(caption)+'</h3><div class="legend">'+lines.map(l=>'<span><i class="dot" style="background:'+l.color+'"></i>'+esc(l.text)+'</span>').join('')+
    '</div><svg viewBox="0 0 532 178" role="img" aria-label="'+esc(caption)+'">'+svg+'</svg></div>';
}
function check(a){
  const {summary:s,meta:m,control,samples}=a;
  const flags=[],notes=[];
  const h=s.total;
  if(!m.completed)flags.push('Прогон не завершён. Итоги предварительные.');
  if(m.end&&m.temporaryWatch&&m.watchAfter!=='0')flags.push('Возврат настройки «Трафик» не подтверждён.');
  if(h.mismatch||h.policyMismatch)flags.push('Есть расхождения выхода с заданием или правилами. Сверьте соединения в журнале.');
  if(s.outages.length)flags.push('Выходов из готовности по снимкам — '+s.outages.length+'. Незавершённых эпизодов — '+s.outages.filter(o=>!o.to).length+'.');
  if(s.delta?.failed)flags.push('Служба зафиксировала сбои DNS ('+s.delta.failed+'). Счётчики относятся ко всему компьютеру.');
  if(s.resets)flags.push('Обнаружен сброс счётчиков. Суммы DNS за период неполны.');
  if(s.gaps)notes.push('Самый длинный интервал между замерами составил '+fmt(s.longestMs/1000)+' с при обычном шаге 10 с.');
  if(s.procGaps||s.faults||s.states!==s.samples||s.samples<Math.floor(s.duration/10)-1)
    flags.push('Есть пропуски телеметрии или ошибки наблюдения. Проверьте журнал событий.');
  if(h.skipped||(m.end&&h.total<m.planned))flags.push('Выполнены не все запланированные переходы.');
  const restarts=a.events.filter(e=>e.code==='BROWSER_RESTART').length;
  if(restarts)notes.push('Перезапусков браузера — '+restarts+'. После перезапуска у тестового профиля нет прежних cookies.');
  if(a.events.some(e=>e.code==='CLOSE_ERROR'))flags.push('Не удалось подтвердить закрытие тестового браузера.');
  if(a.rows.some(v=>v.category==='tool'))notes.push('Ошибки управления браузером учитываются отдельно от сетевых сбоев.');
  if(m.sites.some(q=>!q.enabled))flags.push('Часть адресов исключена предварительной проверкой правил.');
  const essential=s.processSummary.filter(p=>['service','openvpn','mihomo'].includes(p.name));
  if(essential.some(p=>p.added||p.samples<s.samples)||!essential.some(p=>p.name==='service')||!essential.some(p=>p.name==='mihomo'))
    flags.push('В выборке системных процессов менялся состав или недостаёт данных. Перезапуск требует проверки по PID.');
  for(const p of essential){
    if(p.delta>32 && p.delta>p.first*.25 || p.handlesDelta>200)flags.push(name(p.name)+' — заметный рост памяти или дескрипторов. Проверьте график и повторите длительный замер.');
  }
  if(!s.controls.tries||s.controls.success<99.9)flags.push('Контрольные запросы не подтвердили целевые 99,9 %. Ответ сайта и состояние VPN оцениваются отдельно.');
  const ipGroups=group(control.filter(r=>r.ipTag),r=>r.ipTag);
  if([...ipGroups.values()].some(xs=>new Set(xs.map(x=>x.lane)).size>1))
    flags.push('Контрольные сервисы разных направлений увидели одинаковый внешний IP. Это повод сверить выходы.');
  const missing=lanes.filter(l=>!s.byLane[l].known);
  if(missing.length)flags.push('Нет подтверждённых наблюдений для направлений «'+missing.map(name).join('», «')+'».');
  if(a.detail){
    const {breakdown:{all:b},resources,warnings,mapping}=a.detail;
    const codes=[...group(a.web.filter(v=>v.category!=='skipped'&&v.status>=400),v=>v.status)].map(([code,vs])=>'HTTP '+code+' × '+vs.length);
    notes.push('Из '+b.total+' попыток получено конечных ответов HTTP — '+s.pages.replies+
      ', из них 2xx–3xx — '+b.http.ok+'. Загрузка документа завершилась в '+b.load.ok+' случаях. '+
      (codes.length?'Ответы с ошибкой — '+codes.join(', ')+'. Сами по себе они не доказывают обрыв VPN. ':'')+
      (b.http.unknown?'Без результата HTTP — '+b.http.unknown+'. ':'')+
      (resources.totals.suspects?'Долгих запросов без завершения при тайм-ауте — '+resources.totals.suspects+'.':''));
    const shop=s.stores;
    if(Object.keys(s.byStore).length)notes.push('Открытие витрины подтверждено в '+shop.store+' из '+shop.tries+
      ' попыток. Проверка посетителя — '+shop.verification+', доступ ограничен — '+shop.access+
      ', требуется вход — '+shop.login+', содержимое не распознано — '+shop.unknown+', без оценки — '+shop.unchecked+'.');
    if(warnings.byReason.length){
      const top=warnings.byReason[0];
      notes.push('Предупреждений Mihomo по всему компьютеру — '+(warnings.tcp+warnings.udp)+
        '. Самая частая причина — «'+top.reason+'» ('+(top.tcp+top.udp)+'). По доменам теста найдены совпадения — '+warnings.named+'.');
    }
    if(mapping.fake.covered)notes.push('Для '+mapping.fake.covered+' имён увидели '+mapping.fake.unique+
      ' разных FakeIP. Общих FakeIP — '+mapping.fake.shared.length+'. Общих IP назначения у основных сайтов — '+mapping.real.sharedMain+'.');
  }else if(s.pages.errors)notes.push('Ошибки при загрузке страниц — '+s.pages.errors+'. Отказ HTTP или долгая загрузка ресурсов сами по себе не доказывают обрыв VPN.');
  if(s.byError.NAVIGATION_FAILED)notes.push('NAVIGATION_FAILED — инструмент не получил подтверждение перехода.'+(!m.revision?' В первой пробе команда имела отдельный лимит 3 с.':'')+' Эти события не классифицируются как сетевые обрывы.');
  if(s.byError.HTTP_429)notes.push('Сайт ограничил частоту обращений (HTTP 429). Проверьте его номер в журнале и исключите из следующего прогона.');
  if(s.byError.LOAD_TIMEOUT)notes.push('LOAD_TIMEOUT — сервер ответил, но страница не завершила загрузку до конца интервала.');
  if(!s.delta)flags.push('Нет двух последовательных замеров счётчиков DNS.');
  if(!s.samples || s.samples<Math.floor(s.duration/10)*.9)flags.push('Слишком мало замеров для оценки стабильности.');
  if(m.mode==='night'&&(!m.completed||s.duration<28795))notes.push('Полные восемь часов пока не измерены.');
  if(m.mode==='stores')notes.push('Точечная проверка магазинов не измеряет длительную стабильность VPN.');
  if(m.completed && m.mode==='night'){
    const ok=a.web.filter(v=>v.category==='ok'&&v.phase==='normal');
    const start=p95(ok.filter(v=>v.time<m.start+3600000).map(v=>v.response));
    const end=p95(ok.filter(v=>v.time>=m.end-3600000).map(v=>v.response));
    if(start>0 && end>0){
      const growth=(end/start-1)*100;
      notes.push('P95 ответа при обычной нагрузке за первый и последний час — '+fmt(start)+' и '+fmt(end)+' мс. Изменение '+delta(growth)+' %.');
      if(growth>30)flags.push('Задержка P95 выросла более чем на 30 %. Проверьте результат по отдельным направлениям.');
    }
  }
  if(!h.mismatch&&h.known)notes.push('В '+h.known+' сопоставленных переходах выход совпал с ожидаемым. Без сопоставления — '+h.unknown+'. Это выборочная проверка, она не исключает утечек между замерами.');
  const corrected=a.rows.filter(r=>r.via===r.lane&&r.plan&&r.plan!==r.lane);
  if(corrected.length)notes.push('Число переходов, где предварительный выбор по имени отличался от задания, а наблюдаемый выход совпал, — '+corrected.length+'. Правила сети могут изменить выбор после DNS.');
  if(!s.outages.length&&s.states)notes.push('В '+s.states+' снимках все три направления были готовы. Вынужденные отключения и восстановление после потери сети в сценарий не входят.');
  if(!s.changes&&!a.detail)notes.push('Смены имени у одного FakeIP в выборке не замечено. Полный оборот пула не подтверждён.');
  if(m.mode==='pilot')notes.push('Короткий прогон проверяет сценарий и сбор показателей. Для оценки долговременного роста памяти нужны данные всей ночи.');
  return {flags,notes,severe:!!(h.mismatch||h.policyMismatch||s.outages.some(o=>!o.to))};
}
function periods(a){
  const {meta:m,web}=a,step=m.mode==='night'?3600000:180000;
  const result=[];
  for(let t=m.start;t<m.start+m.duration;t+=step){
    const hits=web.filter(v=>v.time>=t&&v.time<t+step);
    if(!hits.length)continue;
    const s=stats(hits);
    const counts=lanes.map(l=>p95(hits.filter(v=>v.lane===l&&v.category==='ok').map(v=>v.response)));
    result.push([time(t),s.tries,pct(s.success),fmt(s.avg),fmt(s.p95),...counts.map(n=>fmt(n)),bad(s.errors)]);
  }
  return result;
}
function helpers(){return {esc,fmt,name,label,time,pct,table,plot}}
function render(a){
  const {meta:m,summary:s,web,rows,samples,processes,control,events}=a;
  const {flags,notes,severe}=check(a);
  const css=fs.readFileSync(path.join(__dirname,'report.css'),'utf8');
  const end=m.start+s.duration*1000;
  const {pages:w,total:h,delta:d}=s;
  const statTable=map=>table('Группа|Попытки|Пропуски|Ответ HTTP|2xx–3xx|Загружено|Успех|Доля|Неуспех|Среднее, мс|P95, мс|DOM P95, мс|Load P95, мс',
    Object.entries(map).map(([k,r])=>[palette[k]?label(k):name(k),r.tries,r.skipped,r.replies,r.http,r.loaded,r.ok,pct(r.success),bad(r.errors),fmt(r.avg),fmt(r.p95),fmt(r.dom),fmt(r.load)]));
  const box=(t,n,detail)=>'<div class="card"><span>'+t+'</span><b>'+n+'</b><small>'+detail+'</small></div>';
  const chart=(title,lines,unit)=>plot(title,lines,m.start,end,unit);
  const procGraph=(title,k,unit)=>chart(title,s.processSummary.map(p=>({
    color:palette[p.name]||'#123456',text:name(p.name),data:[...group(processes.filter(q=>q.name===p.name),q=>q.time)]
      .map(([t,list])=>[t,list.every(q=>Number.isFinite(q[k]))?sum(list.map(q=>q[k])):null])})),unit);
  const line=(color,text,get)=>({color,text,data:samples.map(v=>[v.time,get(v)])});
  const byTime=group(rows,v=>v.slot);
  const failures=[...byTime].map(([,vs])=>[vs[0].time,vs.filter(v=>v.category!=='ok').length]);
  const dirs=lanes.map(lane=>[label(lane),...lanes.map(v=>s.byVia[lane+'-'+v]||0),s.byVia[lane+'-unknown']||0,
    bad(hits(lane,r=>r.route==='mismatch')),bad(hits(lane,r=>r.policyMismatch))]);
  function hits(lane,fn){return rows.filter(r=>r.lane===lane&&fn(r)).length}
  const last=samples.filter(v=>Number.isFinite(v.summary?.fake)).at(-1)?.summary;
  const controlRows=lanes.map(lane=>{
    const checks=control.filter(r=>r.lane===lane),r=stats(checks),tags=checks.map(c=>c.ipTag).filter(Boolean);
    return [label(lane),r.tries,r.ok,pct(r.success),r.known,tags.length,new Set(tags).size||'—',
      tags.length?tags.reduce((n,x,i)=>n+(i&&x!==tags[i-1]?1:0),0):'—'];
  });
  const hourRows=periods(a);
  const costs=group(rows.filter(r=>r.category!=='ok'),resultCode);
  const costsTable=table('Событие|Группа|Всего|Работа|Напрямую|Личный|Первое|Последнее',
    [...costs].map(([key,vs])=>[esc(key),esc(name(vs[0].category)),vs.length,...lanes.map(k=>vs.filter(v=>v.lane===k).length),time(vs[0].time),time(vs.at(-1).time)]));
  const missing=m.sites.filter(q=>!q.enabled).map(q=>esc(q.id)).join(', ');
  const perSite=m.sites.filter(q=>q.enabled&&!q.control).map(site=>{
    const r=stats(web.filter(v=>v.id===site.id));
    return [esc(site.id),label(site.lane),esc(name(site.plan)),r.tries,r.ok,pct(r.success),fmt(r.p95),r.known,
      bad(r.mismatch),bad(r.errors)];
  });
  const cardDetails=w.tries?w.ok+' из '+w.tries+' попыток':'Нет попыток';
  const low=m.mode!=='night';
  const peak=Math.max(0,...rows.map(v=>v.parallel||0));
  const byProcess=table('Процесс|CPU ср.|CPU макс.|Старт, МБ|Конец, МБ|Δ МБ|Пик, МБ|Потоки макс.|Дескр. макс.|Новые PID',
    s.processSummary.map(p=>[label(p.name),pct(p.avg),pct(p.max),fmt(p.first),fmt(p.end),delta(p.delta),fmt(p.peak),fmt(p.threads),fmt(p.handles),p.added]));
  const issues=flags.length?'Проверить результаты':w.errors?'Не все открытия подтверждены':'Нет явных сбоев';
  const allErrors=events.filter(e=>/ERROR|UNAVAILABLE|RESTART|CHECK_/.test(e.code));
  const status=m.completed?'Завершён':m.end?'Прерван':'Промежуточный отчёт';
  const verdict=severe?'Есть расхождения или незавершённые сбои':issues;
  const observed=web.filter(v=>v.category==='ok');
  const urlLinks=['visits.csv','monitor.csv','processes.csv','outages.csv','summary.json'];
  if(a.detail)urlLinks.push('stages.csv','resources.csv','warnings.csv','dns-groups.csv','warning-hosts.csv','addresses.csv','shared.csv');
  const body=[
    '<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
    '<title>Коммутатор · '+date(m.start)+'</title><style>'+css+'</style><body><header><div class="shell">',
    '<div class="top"><div class="brand">КОММУТАТОР &nbsp; / &nbsp; WINDOWS</div><div>'+date(m.start)+' — '+time(end)+' · '+esc(Intl.DateTimeFormat().resolvedOptions().timeZone)+'</div></div>',
    '<div class="heading"><h1>'+(m.mode==='stores'?'Проверка магазинов':low?'Пробный прогон':'Ночная проверка')+'</h1><span class="badge '+(severe?'bad':flags.length||w.errors?'warn':'')+'">'+verdict+'</span></div>',
    '<p>'+status+' · '+duration(s.duration)+' из '+duration(m.duration/1000)+' · Служба '+esc(m.version)+' · '+esc(m.browser)+'</p></div></header>',
    '<main><nav><a href="#review">Вывод</a>'+
    (a.detail?'<a href="#access">Сеть</a>'+(Object.keys(s.byStore).length?'<a href="#stores">Магазины</a>':'')+
      '<a href="#stages">Этапы</a><a href="#requests">Ожидания</a><a href="#fake">FakeIP</a><a href="#warnings">Mihomo</a>':'')+
    '<a href="#pages">Страницы</a><a href="#paths">Маршруты</a><a href="#engine">Служба</a><a href="#resources">Процессы</a><a href="#journal">Журнал</a><button onclick="window.print()">Печать</button></nav>',
    '<div class="grid">',
    box('Ответ HTTP',w.tries?pct(100*w.replies/w.tries):'—',w.replies+' из '+w.tries+', включая 4xx и 5xx'),
    box('Успешные открытия',pct(w.success),cardDetails),
    box('Маршрут сопоставлен',h.known+' / '+h.tries,'Расхождений с заданием — '+h.mismatch),
    box('Сбои DNS',fmt(d?.failed),'Входящих запросов — '+fmt(d?.dns)),
    '</div><section id="review"><h2>Вывод по прогону</h2>',
    flags.length?'<div class="reason alert"><ul>'+flags.map(t=>'<li>'+esc(t)+'</li>').join('')+'</ul></div>':'',
    '<div class="reason">'+notes.map(t=>'<p>'+esc(t)+'</p>').join('')+'</div>',
    '<div class="note">Запланировано переходов — '+m.planned+', попыток — '+h.tries+', пропущено или отменено — '+h.skipped+
    ', без записи — '+Math.max(0,m.planned-h.total)+'. Пропуски исключены из долей успеха. Контрольные запросы учитываются отдельно от обычных страниц. '+(missing?'Не допущены по предварительному выбору — '+missing+'.':'')+'</div></section>',
    detailed.sections(a,helpers()),
    '<section id="pages"><h2>Страницы по направлениям</h2>',statTable(s.byLane),
    '<p class="note">Загрузка требует HTTP 2xx–3xx, готового DOM и события load. Для магазинов с проверкой содержимого успех дополнительно требует подтверждения витрины. Время ответа считается от навигации до заголовков с учётом перенаправлений. P95 — граница для 95 % успешных открытий.</p>',
    '<div class="split">',
    chart('Время до ответа, мс',lanes.map(l=>({text:name(l),color:palette[l],data:observed.filter(v=>v.lane===l).map(v=>[v.time,v.response])})),'мс'),
    chart('Ошибки и пропуски по интервалам',[{color:'#c05432',text:'Страницы и контрольные запросы',data:failures}],'шт.'),
    '</div><details open><summary>Режимы нагрузки</summary>',statTable(s.byPhase),
    '<p class="note">Включены контрольные запросы. Максимум одновременных заданий — '+peak+'. Объём завершённых ресурсов по событиям браузера — '+fmt(h.bytes/1048576)+' МБ. При очередном открытии после ошибки успешно загружено '+h.recovered+' из '+h.retries+'.</p></details>',
    '<details open><summary>'+(low?'Интервалы по три минуты':'Динамика по часам')+'</summary>',
    table('Начало|Попытки|Успех|Ср., мс|P95, мс|Работа P95|Напрямую P95|Личный P95|Ошибки',hourRows),
    '<p class="note">Состав сайтов и параллельность меняются. Сравнение интервалов не является замером пропускной способности канала.</p></details>',
    costs.size?'<details open><summary>Ошибки и пропуски</summary>'+costsTable+'</details>':'',
    '<details><summary>Статистика по сайтам</summary>',
    table('Сайт|Задание|По имени|Попытки|Успешно|Доля|P95, мс|Сопоставлено|Расхождения|Ошибки',perSite,'scroll'),
    '<p class="note">Задание задаётся в списке сайтов. «По имени» — решение службы перед стартом, без проверки IP.</p></details>',
    '</section><section id="paths"><h2>Каким путём ушли соединения</h2>',
    '<p class="note">Строки обозначают ожидаемые направления, первые три столбца — выходы по наблюдениям Mihomo. Учитываются и контрольные запросы.</p>',
    table('Ожидалось|Работа|Напрямую|Личный|Неизвестно|Не по заданию|Не по правилам',dirs),
    '<p class="note">Для исходного адреса сопоставляем TCP-соединение Chrome или Edge с доменом, временем запроса и обезличенным FakeIP. Учитываем задержку выборки до 2,4 с. Повторное использование подключений, другие окна браузера и перенаправления ограничивают точность. Пакеты не перехватываются. Столбец «Не по правилам» отражает отдельный признак службы.</p>',
    '<br><h3>Контроль внешнего IP</h3>',
    table('Направление|Проверки|Успех|Доступность|Сопоставлено|IP получен|Разных IP|Смен IP',controlRows),
    '<p class="note">Адреса сравниваются по одноразовым меткам в пределах одного прогона. Цель доступности — 99,9 %. Прочерк означает отсутствие данных, в том числе когда нет собственного контрольного URL для направления. Равенство адресов само по себе не доказывает ошибку маршрута.</p>',
    '</section><section id="engine"><h2>Служба, DNS и FakeIP</h2>',
    '<p>Состояние получено в '+s.states+' из '+s.samples+' замеров. Интервалов дольше 16 с — '+s.gaps+'. Новых эпизодов потери готовности — '+s.outages.length+'.</p>',
    s.outages.length?table('Направление|Состояние|Начало|Восстановление|Секунды',s.outages.map(o=>[esc(name(o.lane)),esc(o.state),time(o.from),o.to?time(o.to):'Не зафиксировано',fmt(o.seconds)])):'',
    '<br>',table('Входящие DNS|Отказы|Сбои|Из них тайм-ауты|Поздние ответы|Запросы A|Сбросы',[[fmt(d?.dns),fmt(d?.denied),bad(d?.failed),bad(d?.timeouts),fmt(d?.stale),fmt(d?.a),s.resets]]),
    '<br><h3>Соединения Mihomo на всём компьютере</h3>',
    table('Направление|Пиковое число активных|Новые в выборке|Предупреждения|Замеры',lanes.map(l=>{
      const v=s.engine[l];return [label(l),fmt(v.active),fmt(v.seen),fmt(v.warnings),fmt(v.points)];
    })),
    '<p class="note">Предупреждения движка включают повторные попытки, фоновый трафик и обращения за ресурсами страниц. Эти числа нельзя прибавлять к сбоям пользовательского DNS или к ошибкам загрузки сайтов.</p>',
    '<div class="split">',
    chart('Активные соединения TUN',lanes.map(l=>line(palette[l],name(l),v=>v.lanes?.[l]?.active)),'шт.'),
    chart('Скорость трафика, КБ/с',[line('#1665b5','Приём',v=>v.down/1024),line('#07806f','Передача',v=>v.up/1024)],'КБ/с'),'</div>',
    '<p>Последняя отметка пула — '+fmt(last?.fake)+' из '+fmt(last?.capacity)+'. Без подтверждения — '+fmt(last?.pending)+'. Для проверяемых страниц замечено уникальных FakeIP — '+s.uniqueFake+', смен имени — '+s.changes+', между направлениями — '+s.crossRole+'.</p>',
    '<p class="note">Показатели движка включают фоновый трафик компьютера. Счётчики DNS рассчитаны по приращениям между успешными снимками. Эпизоды оцениваются с точностью опроса раз в 10 секунд. Потребление адресов не эквивалентно числу запросов.</p>',
    '</section><section id="resources"><h2>Процессы и ресурсы</h2>',byProcess,
    '<div class="split">',procGraph('Частная память, МБ','privateMB','МБ'),procGraph('Загрузка CPU, %','cpu','%'),procGraph('Открытые дескрипторы','handles','шт.'),procGraph('Потоки','threads','шт.'),'</div>',
    '<p class="note">CPU нормирован на '+fmt(m.cores)+' логических процессоров. Для каждого имени объединены запущенные экземпляры. Новый PID может быть дополнительным процессом. Выделение памяти не доказывает утечку. Ориентир для проверки — рост больше 32 МБ и 25 % либо более 200 дополнительных дескрипторов.</p>',
    '</section><section id="journal"><h2>Журнал открытий</h2><div class="controls"><select id="lane" aria-label="Направление"><option value="">Все направления</option>'+lanes.map(k=>'<option value="'+k+'">'+name(k)+'</option>').join('')+'</select>',
    '<select id="result" aria-label="Результат"><option value="">Все результаты</option><option value="errors">Ошибки и пропуски</option><option value="stores">Магазины</option><option value="unknown">Выход не подтверждён</option><option value="mismatch">Расхождения</option><option value="checks">Контрольные запросы</option></select>',
    '<select id="site" aria-label="Сайт"><option value="">Все сайты</option>'+m.sites.map(q=>'<option>'+esc(q.id)+'</option>').join('')+'</select><span id="count"></span></div>',
    table('Время|Сайт|Задание|По имени|Выход|HTTP|Ответ, мс|DOM, мс|Load, мс|Итог|Витрина',[],'scroll'),
    '<p class="note">Идентификаторы w, d, p соответствуют порядку рабочих, прямых и личных сайтов в локальном списке. Цифра 0 обозначает проверку IP. Имена, IP, содержимое страниц и ключи в отчёт не записываются.</p>',
    '<details><summary>События наблюдения ('+allErrors.length+')</summary>',table('Время|Событие',events.map(e=>[time(e.time),esc(e.code)]),'scroll'),'</details></section>',
    '<footer>Сырые данные в UTC &nbsp; · &nbsp; '+urlLinks.map(l=>'<a href="./'+l+'">'+l+'</a>').join(' &nbsp; ')+'<br>Запись соединений до и после прогона — '+esc(m.watchBefore)+' / '+esc(m.watchAfter??'—')+'. 0 означает выключенную запись.</footer></main>',
    '<script>const rows='+serialize(rows.map(v=>[time(v.time),v.id,v.lane,v.plan,v.via,
      v.storeFirstStatus&&v.storeFirstStatus!==v.status?v.storeFirstStatus+' → '+(v.status||'—'):v.status||'—',
      v.response??'—',v.dom??'—',v.load??'—',resultCode(v),v.route,v.control,v.policyMismatch,
      Object.hasOwn(s.byStore,v.id)?storeText[v.store]||'Без оценки':'']))+';const titles='+serialize(title)+';',
    fs.readFileSync(path.join(__dirname,'journal.js'),'utf8'),'</script></body></html>'];
  return body.join('\n');
}
function build(dir){
  const a=read(dir);
  exportData(dir,a);
  if(a.privateMap)fs.writeFileSync(path.join(dir,'private-addresses.html'),detailed.privatePage(a,helpers()));
  fs.writeFileSync(path.join(dir,'report.html'),render(a));
  return a.summary;
}
module.exports={render,build,check};
if(require.main===module){
  const base=path.resolve(__dirname,'../../local/overnight');
  const arg=process.argv[2];
  if(!/^(pilot|night|stores)-[0-9TZ.-]+$/.test(arg||''))throw Error('Use run directory name');
  const dir=path.join(base,arg);
  if(fs.lstatSync(dir).isSymbolicLink())throw Error('Unexpected directory');
  console.log(build(dir).total);
  console.log(path.join(dir,'report.html'));
}
