'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {once} = require('node:events');
const {run} = require('../../scripts/browser-load/browser-load.cjs');

test('Browser loop uses isolated pages and closes them on completion and cancellation',
  {timeout: 85000}, async t => {
  const requests = [];
  const server = http.createServer((req, res) => {
    if (req.url === '/favicon.ico') return res.writeHead(204).end();
    requests.push(req.url);
    if (req.url === '/slow') return;
    if (req.url === '/reset') return req.socket.destroy();
    res.writeHead(req.url === '/deny' ? 403 : 200, {'Content-Type':'text/html','Cache-Control':'no-store'});
    res.end('<!doctype html><title>Local test</title>');
  });
  server.listen(0, '127.0.0.1');
  t.after(() => { server.closeAllConnections(); server.close(); });
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const rows = [];
  const config = {offline:true, urls:['/ok','/deny','/slow','/reset'].map(s => base + s),
    signal:new AbortController().signal, record:r => rows.push(r), duration:6000, slot:1200};
  await run(config);
  console.log(rows);
  assert.deepEqual(rows.map(r => r.site), [1,2,3,4,1]);
  assert.deepEqual(rows.map(r => r.round), [1,1,1,1,2]);
  assert.equal(rows[0].status, 200);
  assert.equal(typeof rows[0].domMs, 'number');
  assert.equal(rows[1].error, 'HTTP_403');
  assert.equal(rows[2].error, 'NO_RESPONSE_IN_SLOT');
  assert.match(rows[3].error, /^ERR_/);
  assert.equal(rows[4].error, '');
  assert(!JSON.stringify(rows).includes(base));
  assert.equal(requests.filter(s => s === '/ok').length, 2);
  const full = [];
  await run({...config, urls:Array.from({length:10}, (_, i) => base + '/site' + i),
    duration:12000, slot:400, record:r => full.push(r)});
  assert.equal(full.length, 30);
  assert.deepEqual(full.map(r => r.site), Array.from({length:30}, (_, i) => i % 10 + 1));
  assert(full.every(r => r.status === 200 && !r.error));
  assert.equal(full[29].round, 3);

  const controller = new AbortController();
  server.once('request', () => controller.abort());
  await run({...config, urls:[base + '/slow'], signal:controller.signal});
  assert.equal(rows.length, 6);
  assert.equal(rows[5].error, 'STOPPED');
});
