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

function sites(file) {
  const values = fs.readFileSync(file, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (!values.length) throw Error('Список сайтов пуст.');
  return values.map((value, i) => {
    const url = URL.parse(value);
    if (!url || url.protocol !== 'https:' || url.username || url.password)
      throw Error('Нужен адрес HTTPS без пароля в строке ' + (i + 1));
    return url.href;
  });
}

function browserPath() {
  for (const app of ['Google/Chrome/Application/chrome.exe', 'Microsoft/Edge/Application/msedge.exe']) {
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
    observe: null,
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
    } else api.observe?.(packet);
  });
  ws.addEventListener('close', () => {
    for (const done of pending.values()) done(null, true);
    pending.clear();
  });
  return api;
}

async function visit(api, url, until, signal) {
  const {targetId} = await api.send('Target.createTarget', {url: 'about:blank'});
  try {
    const {sessionId} = await api.send('Target.attachToTarget', {targetId, flatten: true});
    const send = (method, args) => api.send(method, args, sessionId);
    await Promise.all([send('Page.enable'), send('Network.enable'), send('Page.setLifecycleEventsEnabled', {enabled:true})]);
    const {frameTree} = await send('Page.getFrameTree');
    const frame = frameTree.frame.id;
    const start = now();
    const row = {utc: new Date().toISOString(), status: '', responseMs: '', domMs: '', error: ''};
    let loader, request;
    const fail = code => {
      if (!row.error) row.error = /^net::ERR_[A-Z0-9_]+$/.test(code) ? code.slice(5) : 'NAVIGATION_FAILED';
    };
    api.observe = ({method, sessionId: from, params: p}) => {
      if (from !== sessionId) return;
      if (method === 'Network.requestWillBeSent' && p.type === 'Document' && p.frameId === frame) {
        loader = p.loaderId;
        request = p.requestId;
        row.status = row.responseMs = row.domMs = row.error = '';
      }
      if (method === 'Network.responseReceived' && p.type === 'Document' && p.requestId === request) {
        row.status = p.response.status;
        row.responseMs = Math.round(now() - start);
      }
      if (method === 'Network.loadingFailed' && p.requestId === request) fail(p.errorText);
      if (method === 'Page.lifecycleEvent' && p.name === 'DOMContentLoaded' &&
          p.frameId === frame && loader && p.loaderId === loader) row.domMs = Math.round(now() - start);
      if (method === 'Page.javascriptDialogOpening')
        send('Page.handleJavaScriptDialog', {accept:false}).catch(() => {});
    };
    // A pending navigation must not hold up the next slot or Ctrl+C.
    if (!signal.aborted && start < until) {
      api.send('Page.navigate', {url}, sessionId, Math.ceil(until - start) + 1000)
        .then(reply => { if (reply.errorText) fail(reply.errorText); }, () => fail('NAVIGATION_FAILED'));
      await sleep(Math.max(0, until - now()), null, {signal}).catch(() => {});
    }
    if (signal.aborted || start >= until) row.error = 'STOPPED';
    else if (!row.error && row.status === '') row.error = 'NO_RESPONSE_IN_SLOT';
    else if (!row.error && row.status >= 400) row.error = 'HTTP_' + row.status;
    else if (!row.error && row.domMs === '') row.error = 'DOM_NOT_READY';
    return {...row};
  } finally {
    api.observe = null;
    await api.send('Target.closeTarget', {targetId}).catch(() => {});
  }
}

async function run({urls, duration = 300000, slot = 10000, signal, record, offline = false}) {
  const exe = browserPath();
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'commutator-load-'));
  let child, api, exited;
  try {
    const args = ['--user-data-dir=' + profile, '--remote-debugging-port=0',
      '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
      '--disable-component-update', '--disable-sync', '--disable-extensions',
      '--disable-background-mode', '--mute-audio', '--new-window'];
    if (offline) args.push('--headless=new', '--proxy-server=http://127.0.0.1:1',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1');
    child = spawn(exe, [...args, 'about:blank'], {stdio:'ignore', windowsHide:offline});
    exited = once(child, 'exit').catch(() => {});
    api = await connect(profile, child, signal);
    await api.send('Browser.setDownloadBehavior', {behavior:'deny'});
    // Keep an empty tab so closing the last site does not end the process.
    const {targetId: anchor} = await api.send('Target.createTarget', {url:'about:blank'});
    async function clearPages() {
      // A close acknowledgement can arrive before a page actually disappears.
      // Refuse to open the next site if any previous pages are still present.
      for (let attempt = 0; attempt < 12; attempt++) {
        const {targetInfos} = await api.send('Target.getTargets');
        const extra = targetInfos.filter(p => p.type === 'page' && p.targetId !== anchor);
        if (!extra.length) return;
        for (const p of extra)
          await api.send('Target.closeTarget', {targetId:p.targetId}).catch(() => {});
        await sleep(50);
      }
      throw Error('Тестовая вкладка не закрылась. Прогон остановлен.');
    }
    await clearPages();
    const start = now(), end = start + duration;
    for (let i = 0; i < Math.ceil(duration / slot) && !signal.aborted && now() < end; i++) {
      const index = i % urls.length;
      const until = Math.min(end, start + (i + 1) * slot);
      if (until <= now()) {
        record({round:Math.floor(i / urls.length) + 1, site:index + 1, utc:new Date().toISOString(),
          status:'', responseMs:'', domMs:'', error:'SLOT_MISSED'});
        continue;
      }
      const row = await visit(api, urls[index], until, signal);
      record({round:Math.floor(i / urls.length) + 1, site:index + 1, ...row});
      await clearPages();
    }
  } finally {
    if (api) {
      await api.send('Browser.close', {}, undefined, 1500).catch(() => {});
      api.close();
    }
    if (child?.pid && child.exitCode === null) {
      await Promise.race([exited, sleep(3000, null, {ref:false})]);
      if (child.exitCode === null && child.signalCode === null) {
        child.kill();
        await Promise.race([exited, sleep(2000, null, {ref:false})]);
      }
    }
    // Never delete a caller-provided profile or a still-running browser's data.
    if (child?.pid && child.exitCode === null && child.signalCode === null)
      throw Error('Не удалось завершить тестовый браузер. Профиль оставлен в ' + profile);
    if (path.dirname(path.resolve(profile)).toLowerCase() !== path.resolve(os.tmpdir()).toLowerCase() ||
        !/^commutator-load-[a-zA-Z0-9]{6}$/.test(path.basename(profile)) || fs.lstatSync(profile).isSymbolicLink())
      throw Error('Неожиданный путь временного профиля.');
    fs.rmSync(profile, {recursive:true, force:true, maxRetries:8, retryDelay:150});
  }
}

async function main() {
  if (!global.WebSocket || !URL.parse) throw Error('Нужен Node.js 22.4 или новее.');
  const urls = sites(path.join(__dirname, 'sites.txt'));
  const stop = new AbortController();
  const cancel = () => stop.abort();
  process.on('SIGINT', cancel);
  process.on('SIGBREAK', cancel);
  const output = path.join(__dirname, 'results');
  fs.mkdirSync(output, {recursive:true});
  const file = path.join(output, new Date().toISOString().replace(/[:.]/g, '-') + '.csv');
  fs.writeFileSync(file, 'round;site;utc;status;responseMs;domMs;error\r\n', {flag:'wx'});
  let count = 0, issues = 0;
  console.log('5 минут, 10 секунд на сайт. Остановка — Ctrl+C. Отчёт будет в папке results.');
  try {
    await run({urls, signal:stop.signal, record(row) {
      fs.appendFileSync(file, Object.values(row).join(';') + '\r\n');
      if (row.error) issues++;
      console.log(++count + '/30', 'сайт ' + row.site, row.error || 'HTTP ' + row.status,
        row.responseMs === '' ? '' : row.responseMs + ' мс');
    }});
  } finally {
    console.log('Переходов ' + count + ', с замечаниями ' + issues + '. Отчёт ' + file);
  }
}
if (require.main === module) main().catch(err => { console.error(err.message); process.exitCode = 1; });
module.exports = {run, sites};
