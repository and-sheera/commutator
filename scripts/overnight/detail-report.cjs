'use strict';
const fs=require('node:fs'),path=require('node:path');
const {fields}=require('./diagnostics.cjs');
const {lanes}=require('./plan.cjs');
const {group,sum,resultCode}=require('./metrics.cjs');
const labels={dns:'DNS',tcp:'TCP',tls:'TLS',http:'HTTP 2xx–3xx',load:'Полная загрузка'};
const meaning=new Map([
  ['DNS · нет IP-адреса','Движок не нашёл адрес. По этой записи нельзя отличить пустой ответ от отсутствующего имени.'],
  ['DNS · имя не найдено','Получен отрицательный ответ для имени.'],
  ['DNS · NXDOMAIN','Сервер DNS сообщил, что имя не найдено.'],
  ['DNS · NODATA','В ответе DNS нет записи запрошенного типа.'],
  ['DNS · тайм-аут','Движок не дождался ответа DNS на выходе.'],
  ['DNS · ошибка сервера (SERVFAIL)','Резолвер сообщил об ошибке обработки запроса.'],
  ['DNS · запрос отклонён (REFUSED)','DNS-сервер отклонил запрос.'],
  ['Нет ответа','Истёк срок подключения. Из этой записи нельзя установить, на каком участке.'],
  ['Соединение отклонено','При подключении получен явный отказ.'],
  ['Доступ запрещён','ОС сообщила об отказе доступа. Определить правило фильтра по нему нельзя.'],
  ['DNS · доступ запрещён','ОС запретила обращение к DNS. Какое правило сработало, неизвестно.']
]);
function accessView(a,{esc,fmt,label,pct,table}){
  const {pages,byLane,stores,byStore}=a.summary;
  const row=(caption,s)=>[caption,s.tries,s.network.response,s.network.failed,pct(s.network.rate),
    s.network.cache,s.network.unknown,s.replies,s.loaded];
  const network='<section id="access"><h2>Доступность по сети</h2>'+
    table('Направление|Попытки|Ответ по сети|Сбой сети|Доля ответов|Кеш|Нет замера|Ответ HTTP|Загружено',
      [row('Все страницы',pages),...lanes.map(l=>row(label(l),byLane[l]))])+
    '<p class="note">Для исходного адреса доля ответов по сети учитывает полученные без кеша ответы, включая отказы сайта, и явные сбои DNS, соединения или TLS. Кеш, сервис-воркер и неопределённые результаты исключены. По одному тайм-ауту нельзя установить причину.</p>'+
    '<p class="note">Два последних столбца относятся к конечному документу. Ответ HTTP включает коды 4xx и 5xx и ответы из кеша. Получение ответа ещё не подтверждает доступ к содержимому.</p></section>';
  if(!Object.keys(byStore).length)return network;
  const name=a.meta.storeBrowser==='edge'?'Edge':'Chrome';
  const mode=a.meta.browserMode==='window'?'Обычное окно '+name:a.meta.browserMode==='headless'?'Браузер без окна':'Режим браузера не указан';
  const line=(id,v)=>[id,v.tries,v.skipped,v.store,pct(v.rate),v.verification,v.access,v.login,v.unknown,v.unchecked];
  return network+'<section id="stores"><h2>Доступ к витринам магазинов</h2>'+
    table('Сайт|Попытки|Пропуски|Витрина|Доля|Проверка|Отказ в доступе|Вход|Не распознано|Без оценки',
      [line('Всего',stores),...Object.entries(byStore).map(([id,v])=>line(esc(id),v))])+
    '<p class="note">'+mode+'. Открытие витрины определяем по признакам страницы. Пропуски исключены из расчёта. Проверка посетителя или ограничение доступа возможны и при HTTP 200. Код 401 или 503 сам по себе не устанавливает причину отказа.</p>'+
    '<p class="note">«Не распознано» означает, что признаков витрины недостаточно. «Без оценки» означает, что результат проверки содержимого не получен. В журнале стрелка показывает смену первого HTTP-кода магазина на конечный.</p></section>';
}
function sections(a,ui){
  if(!a.detail)return '';
  const {esc,fmt,name,label,time,pct,table,plot}=ui;
  const {mapping,resources,warnings,breakdown,bySite}=a.detail;
  const {meta:m,samples}=a;
  const total=breakdown.all;
  const fraction=s=>s.denom?fmt(s.ok)+' / '+fmt(s.denom):'—';
  const ratios=b=>fields.map(k=>fraction(b[k]));
  const siteEntries=m.sites.filter(q=>bySite[q.id]);
  const cards=fields.map(k=>{
    const s=total[k],pctValue=Math.max(0,Math.min(100,s.rate||0));
    return '<div class="stage"><h3>'+labels[k]+'</h3><b>'+pct(s.rate)+'</b><div class="bar"><i style="width:'+pctValue+'%"></i></div><small>'+fraction(s)+' успешно</small></div>';
  }).join('');
  const stages='<section id="stages"><h2>Где завершилась загрузка</h2>'+
    '<div class="stage-grid">'+cards+'</div>'+
    table('Этап|Успешно|Сбой|Повтор соединения|Кеш|Нет замера|P95, мс',
      fields.map(k=>{const s=total[k];return [labels[k],fmt(s.ok),fmt(s.fail),fmt(s.reuse),fmt(s.cache),fmt(s.unknown),fmt(s.p95)]}))+
    '<p class="note">Здесь только обычные страницы. DNS, TCP и TLS измеряем для исходного домена по данным браузера. Каждый процент относится к попыткам, для которых этап наблюдался. Кеш, повторное соединение и неизвестные результаты исключены из этих трёх знаменателей. DNS может завершиться выдачей FakeIP, а TCP — соединением с локальным TUN.</p>'+
    '<p class="note">HTTP и полную загрузку считаем от всех начатых открытий. HTTP учитывает конечный ответ после перенаправлений. Полная загрузка требует успешного HTTP, готового DOM и события load. Запись без ответа не означает, что сервер вернул ошибку.</p>'+
    '<br><h3>Успехи и попытки по направлениям</h3>'+
    table('Выход по заданию|DNS|TCP|TLS|HTTP|Полностью',lanes.map(l=>[label(l),...ratios(breakdown[l])]))+
    '<details><summary>Этапы по каждому сайту</summary>'+
    table('Сайт|Выход по заданию|DNS|TCP|TLS|HTTP|Полностью',siteEntries.map(q=>[esc(q.id),label(q.lane),...ratios(bySite[q.id])]),'scroll')+'</details>'+
    '<p class="note"><a href="stages.csv">Этапы и длительности всех переходов в CSV</a></p></section>';
  const list=resources.items,tot=resources.totals;
  const pending=list.filter(r=>r.suspect);
  const incidents=a.web.filter(v=>['LOAD_TIMEOUT','DOM_TIMEOUT','TIMEOUT'].includes(v.error));
  const pendingByVisit=group(pending,r=>r.time+'-'+r.site);
  const delays=incidents.map(v=>{
    const related=pendingByVisit.get(v.time+'-'+v.id)||[];
    return [time(v.time),esc(v.id),fmt(v.status),fmt(v.dom),fmt(v.limit),fmt(v.trace?.counts?.pending),
      fmt(related.length),esc(related[0]?.host||'—'),fmt(related[0]?.ms)];
  });
  const slow=list.filter(r=>r.outcome==='slow').sort((x,y)=>y.ms-x.ms);
  const problemRows=[...pending,...list.filter(r=>r.outcome==='failed'),...slow];
  const typeNames={Image:'Изображение',Script:'Скрипт',Font:'Шрифт',Stylesheet:'Стили',Document:'Документ',Media:'Медиа'};
  const ref=r=>esc(r.key+(r.ext?'.'+r.ext:''));
  const detailRows=problemRows.slice(0,250).map(r=>[
    time(r.time),esc(r.site),esc(r.host),ref(r),esc(typeNames[r.type]||r.type),
    r.suspect?(r.stage==='headers'?'Нет заголовков':'Нет завершения'):r.outcome==='failed'?'Ошибка':'Медленный',
    esc(r.error||r.status||'—'),fmt(r.ms),fmt(r.bytes),esc(r.warning||'—')]);
  const resourceView='<section id="requests"><h2>Ожидания и ошибки ресурсов</h2>'+
    '<p>Запросов ресурсов — '+fmt(tot.started)+'. С ошибками — '+fmt(tot.failed)+'. Длились от трёх секунд — '+fmt(tot.slow)+'. Без события завершения к закрытию вкладки — '+fmt(tot.pending)+'.</p>'+
    (delays.length?'<br><h3>Страницы, не уложившиеся в отведённое время</h3>'+
      table('Время|Сайт|HTTP|DOM, мс|Лимит, мс|В работе|Из них ≥ 3 с|Дольше всех|Время, мс',delays,'scroll'):
      '<p class="note">Тайм-аутов страниц не зафиксировано.</p>')+
    '<p class="note">При тайм-ауте на '+fmt(tot.suspectVisits)+' стр. осталось запросов без завершения длительностью от 3 с — '+fmt(tot.suspects)+'. Фоновые запросы могут продолжаться после загрузки. У вложенного документа событие завершения может быть недоступно основной вкладке. По одному ожиданию определить причину задержки нельзя.</p>'+
    (pending.length?'<p class="note">У '+fmt(tot.alsoPendingOnSuccess)+' из '+fmt(tot.suspects)+' таких запросов тот же домен и путь встречались без события завершения и на успешно загруженной странице того же сайта.</p>':'')+
    (detailRows.length?'<details '+(pending.length?'open':'')+'><summary>Долгие ожидания, ошибки и медленные ответы</summary>'+
      table('Время|Сайт|Хост|Ресурс|Тип|Состояние|Код|мс|Получено, Б|Mihomo',detailRows,'scroll')+'</details>':'')+
    '<p class="note">Для долгих запросов при тайм-ауте показываем предупреждения по тому же имени, замеченные во время ожидания или в следующие 10 с. Возможны совпадения с фоновым трафиком.</p>'+
    '<p class="note">Хост указан по номеру, ресурс — по одноразовой метке пути. До 250 строк в таблице и до 100 проблемных запросов на вкладку в <a href="resources.csv">resources.csv</a>. Страниц с ограниченной детализацией — '+fmt(tot.truncated)+'.</p></section>';
  const warningRows=warnings.byReason.map(r=>[esc(r.reason),r.tcp,r.udp,r.tcp+r.udp,time(Date.parse(r.first)),time(Date.parse(r.last))]);
  const hostPages=new Map(mapping.rows.map(h=>[h.id,h.pages]));
  const warnHosts=warnings.byDomain.slice(0,150).map(v=>[esc(v.host),esc(name(v.lane)),esc(v.reason),v.count,esc(v.last),esc((hostPages.get(v.host)||[]).join(', '))]);
  const n=warnings.tcp+warnings.udp;
  const detected=sum(lanes.map(l=>a.summary.engine[l].warnings||0));
  const dnsRows=warnings.dnsGroups.map(v=>[v.group,esc(v.reason),v.domains,v.repeats,v.unattributed,
    v.by_domain?v.by_domain.split(',').map(p=>'№'+p.replace(':',' × ')).join(', '):'—']);
  const warningView='<section id="warnings"><h2>Предупреждения Mihomo</h2>'+
    (warnings.snapshots?'<p>По группам причин за время теста — '+fmt(n)+'. Из них TCP — '+fmt(warnings.tcp)+', UDP — '+fmt(warnings.udp)+'. В счётчиках направлений — '+fmt(detected)+'.</p>':
      '<p>Служба не передала группы причин.</p>')+
    (warningRows.length?table('Причина|TCP|UDP|Всего|Первый замер|Последний замер',warningRows)+
      warnings.byReason.filter(w=>meaning.has(w.reason)).map(w=>'<p class="note"><b>'+esc(w.reason)+'</b> — '+esc(meaning.get(w.reason))+'</p>').join(''):'')+
    '<p class="note">Сравниваем накопительные счётчики с началом прогона и предыдущим замером. Служба хранит последние 24 группы. Повторы и трафик других программ входят в числа. Ошибки разрешения имён на выходе Mihomo возможны и после успешной выдачи FakeIP браузеру.</p>'+
    (dnsRows.length?'<br><h3>Повторные подключения по доменам</h3>'+
      table('Группа|Причина|Новые домены|Повторы|Без учёта|Попыток по домену',dnsRows,'scroll')+
      '<p class="note">Отдельная группа для каждого сеанса, выхода и причины. Повтором считается следующая попытка TCP или UDP к тому же домену, даже если первая была до прогона. Это не число запросов DNS. Для новых групп показано до восьми доменов с повторами, включая первую попытку. Номера действуют только внутри группы. <a href="dns-groups.csv">Данные по группам</a></p>':'')+
    (warnHosts.length?'<br><h3>Совпадения по доменам теста</h3>'+table('Хост|Выход|Причина|Повторы и первые попытки|Последнее|Страницы',warnHosts,'scroll'):
      '<p class="note">Нет предупреждений, которые удалось сопоставить по домену с тестовой вкладкой.</p>')+
    '<p class="note">Совпадение домена — дополнительное свидетельство. Конкретный запрос и процесс-источник по нему подтвердить нельзя. Эти строки нельзя складывать с верхней таблицей. <a href="warnings.csv">Изменения по группам</a> · <a href="warning-hosts.csv">Совпадения по домену</a></p></section>';
  const firstPool=samples.find(v=>v.summary?.capacity)?.summary;
  const lastPool=samples.filter(v=>v.summary?.capacity).at(-1)?.summary;
  const stats=(key,caption)=>{
    const g=mapping[key];
    return [caption,fmt(g.covered),fmt(g.unique),fmt(g.shared.length),fmt(g.sharedMain)];
  };
  const sharedRows=['fake','real'].flatMap(k=>mapping[k].shared.map(g=>[
    k==='real'?'IP назначения':'FakeIP',esc(g.token.slice(0,10)),esc(g.ids.join(', ')),esc(g.sites.join(', ')||'—'),esc(g.via.map(name).join(', ')||'—')]));
  const addr='<section id="fake"><h2>FakeIP и общие IP назначений</h2>'+
    '<p>Отметка пула в начале и конце — '+fmt(firstPool?.fake)+' → '+fmt(lastPool?.fake)+' из '+fmt(lastPool?.capacity)+'. Запросов A по счётчику службы — '+fmt(a.summary.delta?.a)+'.</p>'+
    (lastPool?plot('Отметка пула в течение прогона',[{color:'#1665b5',text:'По данным службы',data:samples.map(v=>[v.time,v.summary?.fake])}],
      m.start,m.start+a.summary.duration*1000,''):'')+
    table('Вид|Доменов с данными|Разных IP|Общих IP|Общих у ≥ 2 сайтов из списка',[stats('fake','FakeIP'),stats('real','IP назначения')])+
    '<p class="note">Общий адрес означает, что за время прогона он наблюдался у разных имён. Один IP назначения может обслуживать множество сайтов. Это не означает повторную выдачу FakeIP или ошибку маршрута. Совпадение FakeIP за период также не доказывает одновременную привязку.</p>'+
    (m.localAddresses?'<p><a href="private-addresses.html">Открыть локальную карту с именами и IP →</a></p><p class="note">Содержит рабочие и сторонние домены. Не отправляйте этот файл вместе с отчётом.</p>':'')+
    (sharedRows.length?'<details><summary>Совпадающие адреса по меткам</summary>'+
      table('Вид|Метка|Все имена|Из списка|Выходы доменов',sharedRows.slice(0,250),'scroll')+'</details>':'')+
    '<p class="note"><a href="addresses.csv">Адреса по меткам</a> · <a href="shared.csv">Все совпадения</a>. Для r-номеров учитываются и ресурсы, и перенаправления. Пропущенное соединение не даёт сведений о реальном IP.</p></section>';
  return accessView(a,ui)+stages+resourceView+addr+warningView;
}
// Deliberately separate local-only lookup. No third-party scripts, web fonts,
// external requests or hyperlinks to the observed hosts.
function privatePage(a,{esc,name,fmt,time,table}){
  const {mapping,warnings,resources}=a.detail,{names,ips}=a.privateMap;
  const host=id=>esc(names.get(id)||id);
  const ip=key=>esc(ips.get(key)||key);
  const show=xs=>xs.length?xs.join('<br>'):'—';
  const byId=new Map(mapping.rows.map(v=>[v.id,v]));
  const exit=v=>v.via.length?v.via.map(k=>esc(name(k))).join(', '):'—';
  const IPs=tokens=>show(tokens.map(ip));
  const sources=items=>show(items.map(host));
  const css=fs.readFileSync(path.join(__dirname,'report.css'),'utf8');
  function shared(kind,onlySites){
    const groups=mapping[kind].shared.filter(q=>!onlySites||q.sites.length>=2);
    const rows=groups.map(g=>{
      const ids=onlySites?g.sites:g.ids;
      return [ip(g.token),sources(ids),show(ids.map(id=>byId.get(id)[kind==='fake'?'real':'fake'].map(ip).join(', ')||'—')),
        show(ids.map(id=>exit(byId.get(id))))];
    });
    if(!rows.length)return '<p class="note">В доступных наблюдениях совпадений нет.</p>';
    return table((kind==='real'?'IP назначения|Домены|FakeIP доменов':'FakeIP|Домены|IP назначений')+'|Выходы доменов',rows,'scroll');
  }
  function hosts(main){
    const data=mapping.rows.filter(h=>h.site===main).map(h=>[
      '<b>'+esc(h.id)+'</b>',host(h.id),IPs(h.fake),IPs(h.real),exit(h),main?esc(name(h.lane)):sources(h.pages)]);
    return table('Код|Домен|FakeIP|IP назначения|Выходы|'+(main?'Задание':'На страницах'),data,main?'':'scroll');
  }
  const siteResults=Object.entries(a.detail.bySite).map(([id,b])=>{
    const errors=group(a.web.filter(v=>v.id===id&&v.category!=='ok'&&v.category!=='skipped'),resultCode);
    return [esc(id),host(id),...fields.map(k=>b[k].denom?b[k].ok+' / '+b[k].denom:'—'),
      show([...errors].map(([key,vs])=>esc(key)+' × '+vs.length))];
  });
  const incidents=resources.items.filter(r=>r.suspect || r.outcome==='failed').sort((x,y)=>Number(y.suspect)-Number(x.suspect)||y.ms-x.ms);
  const problemTable=table('Время|Страница|Хост ресурса|Тип|Метка пути|Результат|мс|Также при успехе|Mihomo',incidents.slice(0,1000).map(r=>[
    time(r.time),host(r.site),host(r.host),esc(r.type),esc(r.key+(r.ext?'.'+r.ext:'')),
    r.suspect?(r.stage==='headers'?'Нет заголовков':'Нет события завершения'):esc(r.error||r.status),fmt(r.ms),
    r.alsoPendingOnSuccess?'Да':'—',esc(r.warning||'—')]),'scroll');
  return ['<!doctype html><html lang="ru"><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">',
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'">',
    '<title>Локальная карта FakeIP</title><style>',css,
    'td,th{text-align:left;white-space:normal;vertical-align:top;overflow-wrap:anywhere;min-width:76px}th:first-child,td:first-child{min-width:100px}input{padding:10px;width:min(100%,520px);border:1px solid #8099a9;border-radius:8px;font:inherit}.filter{position:sticky;top:0;padding:12px 0;background:#f1f4f7;z-index:3}section{scroll-margin:80px}.wrap{max-height:620px}.note{margin-bottom:10px}tr[hidden]{display:none}</style>',
    '<body><header><div class="shell"><div class="top"><div class="brand">КОММУТАТОР / ТОЛЬКО ЛОКАЛЬНО</div><span class="badge warn">Содержит домены и IP</span></div>',
    '<h1>Карта FakeIP</h1><p>'+esc(new Date(a.meta.start).toLocaleString('ru-RU'))+' · Домены из тестового браузера и наблюдения Mihomo</p></div></header>',
    '<main><nav><a href="./report.html">← Общий отчёт</a><a href="#main">Сайты</a><a href="#results">Этапы и ошибки</a><a href="#duplicates">Общие IP</a><a href="#all">Ресурсы</a><a href="#warn">Предупреждения</a></nav>',
    '<div class="filter"><input type="search" id="find" placeholder="Поиск по домену, IP или коду" aria-label="Поиск по таблицам"> <small id="found"></small></div>',
    '<section><h2>Главное за прогон</h2><p>Разных FakeIP — '+mapping.fake.unique+'. Разных IP назначения — '+mapping.real.unique+'. Общих у двух и более доменов из списка — '+mapping.real.sharedMain+'.</p>',
    '<p class="note">FakeIP видит браузер до выбора выхода. IP назначения берётся из наблюдавшихся соединений. Это не внешний адрес VPN и не полный список DNS-записей. Прочерк означает, что адрес или выход не попал в выборку. Общие адреса подсчитаны за весь период. Группировка по имени не устанавливает одновременность соединений.</p></section>',
    '<section><h2>Одинаковые IP назначения у основных сайтов</h2>',shared('real',true),
    '<br><h3>Одинаковые FakeIP у разных имён, включая ресурсы</h3>',shared('fake',false),'</section>',
    '<section id="main"><h2>Сайты и контрольные запросы</h2>',hosts(true),'</section>',
    '<section id="results"><h2>Этапы и ошибки по сайтам</h2>',
    '<p class="note">Успешные попытки из числа измеренных. Для DNS, TCP и TLS исключены кеш, повторное соединение и пропуски замеров. Для HTTP и загрузки учтены все открытия обычных страниц.</p>',
    table('Код|Сайт|DNS|TCP|TLS|HTTP|Загрузка|Ошибки',siteResults,'scroll'),'</section>',
    '<section id="duplicates"><h2>Общие IP назначения с учётом ресурсов</h2>',shared('real',false),'</section>',
    '<section id="all"><h2>Домены ресурсов и перенаправлений</h2>',hosts(false),'</section>',
    '<section id="warn"><h2>Предупреждения по совпадению имени</h2><p class="note">Одно и то же имя могут запрашивать другие программы. Совпадение само по себе не доказывает связь с загрузкой конкретной страницы.</p>',
    table('Домен|Выход|Причина|Число|Последнее|Встречался на страницах',warnings.byDomain.map(w=>[
      host(w.host),esc(name(w.lane)),esc(w.reason),w.count,esc(w.last),sources(byId.get(w.host)?.pages||[])]),'scroll'),
    '</section><section><h2>Долгие ожидания и ошибки ресурсов</h2>',
    '<p class="note">До 1 000 записей. Сначала показаны запросы, которые при тайм-ауте страницы оставались активными не менее 3 с. В целях конфиденциальности путь заменён меткой.</p>',problemTable,'</section>',
    '<footer>Храните этот файл и исходные private-*.jsonl только локально. <a href="./report.html">Вернуться к итогам</a></footer></main>',
    '<script>const q=document.getElementById("find"),rows=[...document.querySelectorAll("tbody tr")];function filter(){let n=0;for(const r of rows){r.hidden=!r.textContent.toLowerCase().includes(q.value.trim().toLowerCase());if(!r.hidden)n++}document.getElementById("found").textContent="Строк во всех таблицах — "+n}q.addEventListener("input",filter);filter();</script></body></html>'].join('\n');
}
module.exports={sections,privatePage};
