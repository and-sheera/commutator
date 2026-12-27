// Node 22.4+ provides a WebSocket client. No driver or npm packages required.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: sleep } = require('node:timers/promises');
const { performance } = require('node:perf_hooks');
const now = () => performance.now();

function browserPath(preferred) {
  for (const app of ['Google/Chrome/Application/chrome.exe', 'Microsoft/Edge/Application/msedge.exe']) {
    if(preferred && !(preferred==='edge'?app.startsWith('Microsoft/'):app.startsWith('Google/')))continue;
    for (const root of [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], process.env.LOCALAPPDATA]) {
      if (root && fs.existsSync(path.join(root, app))) return path.join(root, app);
    }
  }
  throw Error('Установленный Chrome или Edge не найден.');
}

async function connect(profile, child, signal) {
  // Only use the random endpoint published inside our own fresh profile.
  const file = path.join(profile, 'DevToolsActivePort');
  const end = now() + 15000;
  while (!signal.aborted && now() < end && child.exitCode === null) {
    if (fs.existsSync(file)) {
      const [port, route] = fs.readFileSync(file, 'utf8').split(/\r?\n/);
      if (/^\d+$/.test(port) && /^\/devtools\/browser\/[a-f0-9-]{36}$/i.test(route)) {
        const ws = new WebSocket('ws://127.0.0.1:' + port + route);
        ws.addEventListener('error', () => {});
        try {
          await once(ws, 'open', {signal: AbortSignal.any([signal, AbortSignal.timeout(3000)])});
          return channel(ws);
        } catch { ws.close(); }
      }
    }
    await sleep(100);
  }
  throw Error('Не удалось открыть отдельное окно браузера. Проверьте ограничения запуска Chrome или Edge.');
}

function channel(ws) {
  const pending = new Map();
  let seq = 0;
  const api = {
    listeners: new Map(),
    close() { ws.close(); },
    send(method, params = {}, sessionId, timeout = 3000) {
      return new Promise((resolve, reject) => {
        if (ws.readyState !== WebSocket.OPEN) return reject(Error('Тестовое окно закрыто.'));
        const id = ++seq;
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(Error('Браузер не ответил на ' + method));
        }, timeout);
        pending.set(id, (result, error) => {
          clearTimeout(timer);
          if (error) reject(Error('Не выполнена команда браузера ' + method));
          else resolve(result);
        });
        ws.send(JSON.stringify({id, method, params, sessionId}));
      });
    }
  };
  ws.addEventListener('message', e => {
    const packet = JSON.parse(e.data);
    if (packet.id) {
      pending.get(packet.id)?.(packet.result, packet.error);
      pending.delete(packet.id);
    } else api.listeners.get(packet.sessionId)?.(packet);
  });
  ws.addEventListener('close', () => {
    for (const done of pending.values()) done(null, true);
    pending.clear();
  });
  return api;
}

// Isolate each visit's events. Never attach to the operator's browser.
const {isIP}=require('node:net');
const {networkLog}=require('./network.cjs');
const {storeHosts}=require('./plan.cjs');
const {createHmac,randomBytes}=require('node:crypto');
const salt=randomBytes(32);
function tag(text) {return createHmac('sha256',salt).update(text).digest('hex').slice(0,16)}
async function launch(signal,offline=false,windowed=false,preferred) {
  const exe=browserPath(preferred), profile=fs.mkdtempSync(path.join(os.tmpdir(),'commutator-night-'));
  const child=spawn(exe,['--user-data-dir='+profile,'--remote-debugging-port=0',...(windowed?[]:['--headless=new']),
    '--disable-sync','--no-default-browser-check','--no-first-run','--disable-extensions',
    '--disable-background-mode','--disable-background-networking','--disable-component-update',
    '--auth-server-allowlist=invalid.invalid','--mute-audio','--disable-notifications',
    '--disable-quic',...(offline?['--proxy-server=http://127.0.0.1:1','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE 127.0.0.2']:[]),
    'about:blank'],{stdio:'ignore',windowsHide:true});
  const done=once(child,'exit').catch(()=>{});
  let api;
  async function close(){
    await api?.send('Browser.close',{},undefined,1500).catch(()=>{});
    api?.close();
    await Promise.race([done,sleep(3000,null,{ref:false})]);
    if(child.pid && child.exitCode===null && child.signalCode===null) {
      child.kill();
      await Promise.race([done,sleep(2000,null,{ref:false})]);
    }
    if(!child.pid || child.exitCode!==null || child.signalCode!==null) {
      if(!fs.lstatSync(profile).isSymbolicLink())
        fs.rmSync(profile,{recursive:true,force:true,maxRetries:8,retryDelay:150});
    } else throw Error('BROWSER_STILL_RUNNING');
  }
  try {
    api=await connect(profile,child,signal);
    await api.send('Browser.setDownloadBehavior',{behavior:'deny'});
    return {close,version:(await api.send('Browser.getVersion')).product,
      engine:path.basename(exe).toLowerCase()==='msedge.exe'?'edge':'chrome',
      visit:(site,ms,trace)=>visit(api,site,ms,signal,trace,offline,windowed)};
  } catch(e){await close();throw e}
}
// Inspect only the active document's accessible controls. Never return page
// text, account details, paths or challenge tokens to the measurement log.
function pageState(nodes,store) {
  let catalog=false,basket=false,search=false;
  let title='',content=0,controls=0;
  const words=[];
  for(const node of nodes){
    if(node.ignored)continue;
    const role=node.role?.value,name=node.name?.value||'';
    if(role==='RootWebArea')title=name;
    if(role==='StaticText')content+=name.trim().length;
    if(['RootWebArea','StaticText','heading','alert','button'].includes(role)&&words.length<200)words.push(name);
    if(node.properties?.some(p=>p.name==='disabled'&&p.value?.value))continue;
    if(['link','button','textbox','searchbox'].includes(role))controls++;
    if(['link','button','menuitem','tab'].includes(role)){
      if(/каталог/i.test(name))catalog=true;
      if(/корзин[аеуы]/i.test(name))basket=true;
    }
    if(role==='searchbox'||(role==='textbox'&&/поиск|найти|искать/i.test(name)))search=true;
  }
  const text=words.join(' ').replace(/\s+/g,' ').slice(0,store?3000:600);
  if(/доступ.{0,64}(?:ограничен|закрыт|запрещ[её]н|заблокирован)|access (?:denied|restricted|to [^ ]+ is forbidden)|запрос заблокирован/i.test(text))return 'access';
  if(/провер(?:ка|яем|ьте) (?:вашего |ваш )?(?:браузера|браузер|безопасности)|подтвердите.{0,60}(?:робот|человек)|вы не робот|пройдите проверку|captcha|checking your browser|verify you are human/i.test(text))return 'verification';
  if(/just a moment|одну минуту|are you a robot|подтвердите, что вы|before you continue|подтвердите возраст/i.test(title))return 'verification';
  if(/^(войти |вход(?: |$)|авторизация|sign in|log ?in\b)|(?:log ?in|sign in|войти) (?:to |в )/i.test(title))return 'login';
  if(store)return Number(catalog)+Number(basket)+Number(search)>=2?'store':'unknown';
  if(/^(?:403|404|50[0234]|error\b|ошибка |forbidden|attention required|проверка доступа|страница недоступна)/i.test(title))return 'access';
  return (content>=80||controls>=3||(content>=12&&controls>0))?'open':'empty';
}
async function visit(api,site,ms,signal,trace,offline,windowed) {
  const row={time:Date.now(),id:site.id,lane:site.lane,control:!!site.control,error:''};
  const network=networkLog(site,trace?.identify||(()=>site.id),tag,trace?.address||(()=>{}));
  row.limit=ms;
  let targetId,sid,resolve,timer,start,request,loader,finished=false,approved=false,secure=false;
  const store=site.store===true && !site.control;
  const inspect=site.inspect===true&&!site.control;
  const wait=new Promise(r=>resolve=r);
  function finish(err='') {
    if(finished)return;
    finished=true;
    row.error=err;
    resolve();
  }
  const abort=()=>finish('STOPPED');
  const fail=reason=>finish(/^net::ERR_[A-Z0-9_]+$/.test(reason)?reason.slice(5):'NAVIGATION_FAILED');
  signal.addEventListener('abort',abort,{once:true});
  function complete(){
    if(store){
      row.store??='unknown';
      if(row.store==='unknown'&&[401,403,451].includes(row.status))row.store='access';
    }
    finish(row.status>=400?'HTTP_'+row.status:!row.status?'NO_HTTP':row.dom==null?'NO_DOM':
      store&&row.store!=='store'?'STORE_'+row.store.toUpperCase():'');
  }
  timer=setTimeout(()=>{
    if((store||inspect)&&row.load!=null)complete();
    else finish(!row.status?'TIMEOUT':row.dom==null?'DOM_TIMEOUT':'LOAD_TIMEOUT');
  },ms);
  try{
    targetId=(await api.send('Target.createTarget',{url:'about:blank',background:!windowed,
      ...(windowed?{newWindow:true}:{})})).targetId;
    sid=(await api.send('Target.attachToTarget',{targetId,flatten:true})).sessionId;
    const send=(m,p)=>api.send(m,p,sid);
    await Promise.all([send('Page.enable'),send('Network.enable'),send('Page.setLifecycleEventsEnabled',{enabled:true})]);
    // Apply exclusions before navigation, including redirects and subresources.
    const blocked=['dns-shop.ru',...(inspect?site.blocked||[]:[])];
    const patterns=blocked.flatMap(host=>[host,'*.'+host].flatMap(h=>['/',':*/'].map(suffix=>({
      urlPattern:'*://'+h+suffix+'*',requestStage:'Request'
    }))));
    await send('Fetch.enable',{patterns});
    const frame=(await send('Page.getFrameTree')).frameTree.frame.id;
    // A verification page may replace itself after load. Keep the original
    // overall deadline, and discard results from any superseded document.
    async function observe(id){
      if((store?!approved:!secure)||row.status===429){complete();return}
      let firstReady;
      while(!finished && loader===id){
        const tree=await send('Accessibility.getFullAXTree',{}).catch(()=>null);
        if(finished||loader!==id)return;
        const state=tree?.nodes?pageState(tree.nodes,store):'unknown';
        if(!store){
          row.page=state;
          if(state==='open'||row.status>=400||now()-start-row.load>=2200){complete();return}
        }else if(state==='store'&&row.status>=200&&row.status<300&&row.dom!=null){
          firstReady??=now();
          if(now()-firstReady>=600){
            row.store='store';complete();return;
          }
        }else{
          firstReady=undefined;
          row.store=state==='store'?'unknown':state;
        }
        await sleep(350,null,{ref:false});
      }
    }
    start=now();
    if(signal.aborted || finished){finish('STOPPED');return row}
    api.listeners.set(sid,({method,params:p})=>{
      if(method==='Fetch.requestPaused'){
        send('Fetch.failRequest',{requestId:p.requestId,errorReason:'BlockedByClient'}).catch(()=>{});
        return;
      }
      if(finished)return;
      network.receive(method,p,frame);
      if(method==='Page.javascriptDialogOpening')send('Page.handleJavaScriptDialog',{accept:false}).catch(()=>{});
      if(method==='Network.requestWillBeSent' && p.type==='Document' && p.frameId===frame){
        const first=p.redirectResponse;
        delete row.page;
        secure=false;
        if(store){
          if(first)row.storeFirstStatus??=first.status;
          delete row.store;
          approved=false;
        }
        if(request && !row.redirects && first && !first.fromDiskCache && !first.fromServiceWorker &&
           /^198\.(18|19)\./.test(first.remoteIPAddress||''))row.firstFake=tag(first.remoteIPAddress);
        if(request)row.redirects=(row.redirects||0)+1;
        request=p.requestId;loader=p.loaderId;
        if(URL.parse(p.request.url)?.hostname!==site.host)row.otherHost=true;
        for(const k of ['status','response','dom','load','fake','cached','dnsMs','tlsMs','tcpMs']) delete row[k];
      }
      if(method==='Network.responseReceived' && p.type==='Document' && request===p.requestId) {
        const r=p.response,t=r.timing;
        const dest=URL.parse(r.url),domain=site.host.replace(/^www\./,'');
        secure=(offline&&site.host==='127.0.0.1')||(r.securityState==='secure'&&dest?.protocol==='https:'&&
          (dest.hostname===domain||dest.hostname.endsWith('.'+domain)));
        if(store){
          row.storeFirstStatus??=r.status;
          approved=dest?.hostname===site.host&&((offline&&site.host==='127.0.0.1')||
            (storeHosts.has(site.host)&&dest.protocol==='https:'&&!dest.port&&r.securityState==='secure'));
        }
        row.response=Math.round(now()-start);
        row.status=r.status;
        row.cached=!!(r.fromDiskCache||r.fromServiceWorker||r.fromPrefetchCache);
        if(/^198\.(18|19)\./.test(r.remoteIPAddress||''))row.fake=tag(r.remoteIPAddress);
        for(const [name,field] of [['dnsMs','dns'],['tcpMs','connect'],['tlsMs','ssl']]){
          if(t && t[field+'Start']>=0 && t[field+'End']>=t[field+'Start'])
            row[name]=Math.round(t[field+'End']-t[field+'Start']);
        }
        if(row.tcpMs!=null && row.tlsMs!=null)row.tcpMs=Math.max(0,row.tcpMs-row.tlsMs);
      }
      if(method==='Network.loadingFailed' && request===p.requestId)fail(p.errorText);
      if(method==='Network.loadingFinished')row.bytes=(row.bytes||0)+Math.round(p.encodedDataLength||0);
      if(method==='Page.lifecycleEvent' && p.frameId===frame && loader && p.loaderId===loader){
        if(p.name==='DOMContentLoaded')row.dom=Math.round(now()-start);
        if(p.name==='load'){
          row.load=Math.round(now()-start);
          if(store||inspect)void observe(loader);
          else complete();
        }
      }
    });
    // Page.navigate may wait for response headers. Use the visit deadline, not the short RPC timeout.
    api.send('Page.navigate',{url:site.url},sid,ms+1000)
      .then(r=>{if(r.errorText)fail(r.errorText)},()=>fail('NAVIGATION_FAILED'));
    await wait;
    if(site.control && !row.error && !row.otherHost) {
      const r=await send('Network.getResponseBody',{requestId:request}).catch(()=>null);
      const body=r && !r.base64Encoded ? r.body.trim():'';
      const ip=body.match(/^ip=(.+)$/m)?.[1]?.trim()||body;
      if(isIP(ip) && !/^(127\.|::1$|198\.(18|19)\.)/.test(ip))row.ipTag=tag(ip);
      else row.error='CONTROL_FORMAT';
    } else if(site.control && !row.error)row.error='CONTROL_REDIRECT';
  }catch{row.error='BROWSER_ERROR'}
  finally{
    row.end=Date.now();
    row.trace=network.result(row.error);
    clearTimeout(timer);
    signal.removeEventListener('abort',abort);
    api.listeners.delete(sid);
    if(targetId)await api.send('Target.closeTarget',{targetId}).catch(()=>{row.closeFailed=true});
  }
  return row;
}
module.exports={launch,tag};
