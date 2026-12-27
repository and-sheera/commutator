// Run DNS and a local SOCKS client path without a TUN. All peers stay on loopback.
// The SOCKS fixtures return synthetic DNS frames and never forward a connection.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import dgram from 'node:dgram';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';

const [engine, dir, file, nextPool, darwinFile] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(file, 'utf8'));
const host = '127.0.0.1';
const peers = [];
const hits = [];
let child, deny = false;
async function listen(handler) {
    const server = net.createServer(handler);
    peers.push(server);
    server.listen(0, host);
    await once(server, 'listening');
    return server.address().port;
}
function frame(payload) {
    const len = Buffer.alloc(2);
    len.writeUInt16BE(payload.length);
    return Buffer.concat([len, payload]);
}
function txt(packet,lane) {
    let pos = 12;
    while (packet[pos]) pos += 1 + packet[pos];
    const reply = Buffer.from(packet.subarray(0,pos+5));
    reply.writeUInt16BE(0x8180,2);
    reply.writeUInt16BE(1,6);
    reply.writeUInt32BE(0,8);
    assert.equal(reply.readUInt16BE(pos+1),16);
    const body = Buffer.from(lane);
    const answer = Buffer.from([192,12,0,16,0,1,0,0,0,60,0,body.length+1,body.length]);
    return Buffer.concat([reply,answer,body]);
}
async function udp(handler) {
    const socket = dgram.createSocket('udp4');
    peers.push(socket);
    socket.on('message',handler);
    socket.bind(0,host);
    await once(socket,'listening');
    return socket;
}
async function udpMock(name, dest) {
    const relay = await udp((packet,from)=>{
        assert.equal(from.address,host);
        assert.deepEqual([...packet.subarray(0,8)], [0,0,0,1,127,0,0,1]);
        assert.equal(packet.readUInt16BE(8),dest);
        hits.push(name);
        const response = txt(packet.subarray(10),name);
        relay.send(Buffer.concat([packet.subarray(0,10),response]),from.port,host);
    });
    const port = relay.address().port;
    const control = await listen(socket=>{
        socket.on('error',()=>{});
        let pending=Buffer.alloc(0), ready=false;
        socket.on('data',chunk=>{
            pending=Buffer.concat([pending,chunk]);
            if(!ready){
                if(pending.length<2 || pending.length<2+pending[1])return;
                assert.equal(pending[0],5);
                pending=pending.subarray(2+pending[1]);
                socket.write(Buffer.from([5,0]));
                ready=true;
            }
            if(pending.length<10)return;
            assert.deepEqual([...pending.subarray(0,3)],[5,3,0]);
            socket.write(Buffer.from([5,0,0,1,127,0,0,1,port>>8,port&255]));
        });
    });
    return {name,type:'socks5',server:host,port:control,udp:true};
}
function mock(lane, dest) {
    return socket => {
        socket.on('error', () => {});
        socket.setTimeout(4000, () => socket.destroy());
        let state = 0, pending = Buffer.alloc(0);
        socket.on('data', chunk => {
            pending = Buffer.concat([pending, chunk]);
            if (state === 0) {
                if (pending.length < 2 || pending.length < 2 + pending[1]) return;
                assert.equal(pending[0], 5);
                pending = pending.subarray(2 + pending[1]);
                socket.write(Buffer.from([5, 0]));
                state++;
            }
            if (state === 1) {
                if (pending.length < 10) return;
                assert.deepEqual([...pending.subarray(0,8)], [5,1,0,1,127,0,0,1]);
                assert.equal(pending.readUInt16BE(8), dest);
                pending = pending.subarray(10);
                hits.push(lane);
                if (deny && lane === 'lane-0') { socket.destroy(); return; }
                socket.write(Buffer.from([5,0,0,1,127,0,0,1,0,0]));
                state++;
            }
            while (pending.length >= 2 && pending.length >= 2 + pending.readUInt16BE()) {
                const end = 2 + pending.readUInt16BE();
                const packet = pending.subarray(2,end);
                pending = pending.subarray(end);
                socket.end(frame(txt(packet,lane)));
            }
        });
    };
}

// Single loopback socket with bounded batches and no retries. Measure distinct
// names, not repeated cache hits or resolver performance on the Internet.
async function measure(first, prefix) {
    const pending = new Map(), owners = new Map();
    const firstIp = first.split('.').reduce((value,part)=>value*256+Number(part),0);
    const capacity = 2 ** (32 - prefix) - 5;
    let reused=false;
    const socket = await udp((packet,from)=>{
        assert.equal(from.port,port);
        const id=packet.readUInt16BE();
        const done=pending.get(id);
        if (!done) return;
        pending.delete(id);
        assert.equal(packet[3]&15,0);
        assert.equal(packet.readUInt16BE(6),1);
        const ip=packet.readUInt32BE(packet.length-4);
        assert(ip >= firstIp && ip < firstIp + capacity);
        if(ip===firstIp || owners.has(ip)) done(true);
        else {owners.set(ip,id);done(false);}
    });
    const start=performance.now();
    for(let i=1;i<=capacity;i+=16){
        const tasks=[];
        for(let id=i;id<i+16;id++){
            const label=Buffer.from('n'+id);
            const head=Buffer.from([id>>8,id&255,1,0,0,1,0,0,0,0,0,0,label.length]);
            const q=Buffer.concat([head,label,Buffer.from([4,116,101,115,116,0,0,1,0,1])]);
            tasks.push(new Promise((resolve,reject)=>{
                const timer=setTimeout(()=>reject(new Error('Missing local FakeIP reply')),3000);
                pending.set(id&0xffff,reused=>{clearTimeout(timer);resolve(reused);});
                socket.send(q,port,host);
            }));
        }
        const results=await Promise.all(tasks);
        if(results.some(Boolean)){reused=true;break;}
        if(owners.size===10000)console.log('10,000 distinct FakeIP over UDP, ms:',Math.round(performance.now()-start));
    }
    assert(reused);
    assert.equal(owners.size+1,capacity);
    console.log('Verified native reuse boundary /'+prefix+':',capacity,'unique addresses');
}
let port;
async function ask(name, type) {
    const socket = net.createConnection(port, host);
    socket.setTimeout(4500, () => socket.destroy(new Error('DNS timed out')));
    try {
        await once(socket,'connect');
        const q = Buffer.from([0x12,0x34,1,0,0,1,0,0,0,0,0,0]);
        const labels = name.split('.').map(s=>Buffer.concat([Buffer.from([s.length]),Buffer.from(s)]));
        socket.write(frame(Buffer.concat([q,...labels,Buffer.from([0,0,type,0,1])])));
        let data = Buffer.alloc(0);
        for await (const chunk of socket) {
            data = Buffer.concat([data,chunk]);
            if (data.length < 2 || data.length < data.readUInt16BE()+2) continue;
            const r = data.subarray(2);
            assert.equal(r.readUInt16BE(),0x1234);
            if ((r[3]&15) !== 0 || !r.readUInt16BE(6)) return null;
            return type===1 ? [...r.subarray(-4)].join('.') : r.subarray(-6).toString();
        }
        throw new Error('Empty DNS frame');
    } finally { socket.destroy(); }
}
async function start() {
    child = spawn(engine, ['-d',dir,'-f',file], {cwd:dir, windowsHide:true, stdio:'ignore'});
    await once(child, 'spawn');
    for(let i=0;i<80;i++) {
        if (child.exitCode!==null) throw new Error('DNS child exited');
        const socket=net.createConnection(port,host);
        try { await once(socket,'connect'); return; }
        catch { await delay(50); } finally { socket.destroy(); }
    }
    throw new Error('No DNS listener');
}
async function stop() {
    if(child?.exitCode===null && child.signalCode===null) {
        const closed=once(child,'exit');
        child.kill();
        await closed;
    }
}
// Use the Darwin rules as generated, including the reserved-IP reject and
// closed VPN selectors. The client only knows the FakeIP, never the domain.
async function checkDarwinDirect() {
    const plan = JSON.parse(fs.readFileSync(darwinFile,'utf8'));
    assert.equal(plan.tun.device, 'utun80');
    assert.equal(plan.profile['store-fake-ip'],true);
    assert.equal(plan.dns['fake-ip-range'],'198.18.0.1/15');
    const name = 'local.test';
    const direct = plan.proxies.find(p => p.name === 'lane-3');
    assert.equal(direct.type, 'direct');
    assert.equal(direct['interface-name'], 'test-uplink');
    assert.deepEqual(plan.dns['nameserver-policy']['+.'+name], ['udp://192.0.2.53:53#lane-3']);
    const echo = await listen(socket => {
        socket.on('error', () => socket.destroy());
        socket.pipe(socket);
    });
    const dns = await udp((packet,from) => {
        const end = packet.indexOf(0,12)+5;
        const reply = Buffer.from(packet.subarray(0,end));
        assert.deepEqual(reply.subarray(12,end-4),Buffer.from('\x05local\x04test\0'));
        assert.equal(reply.readUInt16BE(end-4),1);
        reply.writeUInt16BE(0x8180,2);
        reply.writeUInt16BE(1,6);
        reply.writeUInt32BE(0,8);
        dns.send(Buffer.concat([reply,Buffer.from('c00c000100010000000100047f000001','hex')]),from.port,host);
    });
    const denied = await listen(socket => {
        socket.destroy();
        assert.fail('Direct traffic reached a VPN');
    });
    plan.proxies = plan.proxies.map(p => p === direct ? {name:p.name,type:p.type,udp:true} :
        {name:p.name,type:'socks5',server:host,port:denied});
    plan.tun = {enable:false};
    plan.dns.listen = host+':'+port;
    plan.dns.nameserver = ['rcode://refused'];
    plan.dns['default-nameserver'] = ['udp://127.0.0.1:9#REJECT'];
    plan.dns['nameserver-policy'] = {['+.'+name]:['udp://'+host+':'+dns.address().port+'#lane-3']};
    plan['socks-port'] = await listen(socket => socket.destroy());
    await new Promise(resolve => peers.pop().close(resolve));
    fs.writeFileSync(file, JSON.stringify(plan));
    await start();
    const alias = await ask(name,1);
    assert.equal(alias,'198.18.0.4');
    const client = net.createConnection(plan['socks-port'],host);
    client.setTimeout(5000, () => client.destroy(new Error('Darwin direct TCP timeout')));
    try {
        await once(client,'connect');
        client.write(Buffer.from([5,1,0]));
        const [greeting] = await once(client,'data',{signal:AbortSignal.timeout(5000)});
        assert.deepEqual(greeting,Buffer.from([5,0]));
        client.write(Buffer.from([5,1,0,1,...alias.split('.').map(Number),echo>>8,echo&255]));
        client.write('direct-ok');
        let received = Buffer.alloc(0);
        for await (const chunk of client) {
            received = Buffer.concat([received,chunk]);
            if (received.length >= 2) assert.equal(received[1],0);
            if (received.subarray(-9).toString()==='direct-ok') break;
        }
        assert.equal(received.subarray(-9).toString(),'direct-ok');
    } finally { client.destroy(); await stop(); }
    console.log('OK: Darwin direct FakeIP TCP echo with closed VPN selectors');
}
try {
    const dest = await listen(socket=>{hits.push('bypass');socket.destroy();});
    port = await listen(socket=>socket.destroy());
    await new Promise(resolve=>peers.pop().close(resolve));
    await checkDarwinDirect();
    const {dns}=config;
    assert.deepEqual(config.proxies.map(p=>p.type),['openvpn','wireguard','vless','direct','trojan','direct','wireguard']);
    assert.equal(config.proxies.at(-1)['amnezia-wg-option'].jc,4);
    const options = config.proxies.at(-1)['amnezia-wg-option'];
    assert.deepEqual([options.s1, options.s2, options.h1, options.h2], [150,25,'150-180','25-35']);
    assert.equal(config.profile['store-fake-ip'],false);
    assert.equal(config.rules.at(-1),'MATCH,REJECT');
    assert(config.rules.includes('IP-CIDR,10.55.0.0/16,lane-0'));
    assert(config.rules.includes('DOMAIN-SUFFIX,blocked.test,REJECT'));
    assert(config.rules.includes('IP-CIDR,10.88.0.0/16,REJECT'));
    assert.deepEqual(config.dns['nameserver-policy']['+.blocked.test'],['rcode://refused']);
    assert.equal(config.proxies.at(-2)['interface-name'],'Commutator TAP');
    assert(config.rules.includes('IP-CIDR,10.90.0.0/16,lane-6'));
    config.tun = {enable:false};
    config.proxies = await Promise.all(config.proxies.map(async ({name})=>({
        name,type:'socks5',server:host,port:await listen(mock(name,dest))
    })));
    dns.listen = host+':'+port;
    for(const list of [dns.nameserver,dns['default-nameserver'],...Object.values(dns['nameserver-policy'])]) {
        for(let i=0;i<list.length;i++) {
            if(list[i]==='rcode://refused') continue;
            const tag = /^udp:\/\/[0-9.]+:53#(lane-\d+)$/.exec(list[i])?.[1];
            assert(config.proxies.some(p=>p.name===tag));
            list[i]='tcp://'+host+':'+dest+'#'+tag;
        }
    }
    assert.deepEqual(dns.fallback,[]);
    assert(!config['external-controller'] && !config['allow-lan']);
    fs.writeFileSync(file,JSON.stringify(config));
    await start();
    assert.equal(await ask('secret.blocked.test',16),null);
    for (const local of ['printer.lan', 'router.home.arpa']) {
        assert.equal(await ask(local,16),null);
    }
    assert.deepEqual(hits,[]);
    console.log('OK: blocked VPN and local names without physical DNS made no upstream requests');
    const a=await ask('first.work.test',1);
    const b=await ask('other.test',1);
    assert.match(a,/^198\.19\./);
    assert.match(b,/^198\.19\./);
    assert.notEqual(a,b);
    assert.equal(await ask('first.work.test',1),a);
    assert.equal(await ask('first.work.test',28),null);
    assert.deepEqual(hits,[]);
    console.log('OK: distinct local FakeIP A replies before upstream, AAAA suppressed');
    for(const [name,lane] of [['private.work.test','lane-0'],['work.test','lane-0'],['vless.test','lane-2'],['sub.local.test','lane-3'],['secure.test','lane-4'],['site.push.test','lane-6'],['outside.test','lane-8']]){
        const before=hits.length;
        assert.equal(await ask(name,16),lane);
        assert.equal(await ask(name,16),lane);
        assert.deepEqual(hits.slice(before),[lane]);
    }
    assert.equal(await ask('fixture.commutator.test',1),'192.0.2.17');
    for (const id of [0,1,2,4,6,8]) {
        const name = 'fresh.lane-'+id+'.fixture.commutator.test';
        assert.equal(await ask(name,16),'lane-'+id);
    }
    console.log('OK: DNS priority, exact suffix, cache, proxy binding and catch-all');
    deny=true;
    hits.length=0;
    let failed=false;
    try {failed=(await ask('refuse.work.test',16))===null;} catch(e) {
        if(!['DNS timed out','Empty DNS frame'].includes(e.message) && e.code!=='ECONNRESET')throw e;
        failed=true;
    }
    assert(failed && hits.length>0 && hits.every(lane=>lane==='lane-0'));
    console.log('OK: no direct or other DNS on failure');
    await stop();
    await start();
    const fresh=await ask('different.test',1);
    assert.match(fresh,/^198\.19\./);
    assert(fresh===a || fresh===b);
    console.log('OK: negative control reproduces address reuse without the journal');
    await stop();
    assert.equal(nextPool, '198.19.64.1/18');
    dns['fake-ip-range']=nextPool;
    fs.writeFileSync(file, JSON.stringify(config));
    await start();
    const moved=await ask('different.test',1);
    assert.match(moved,/^198\.19\.64\./);
    assert.notEqual(moved,a);
    assert.notEqual(moved,b);
    await measure(moved,18);
    console.log('OK: fresh /18 on restart, no earlier addresses issued');
    await stop();
    // Measure the allocator independently of persistence so this test does not
    // need 260,000 synchronous writes. The service stops before the wrap.
    dns['fake-ip-range']='198.18.0.1/15';
    fs.writeFileSync(file, JSON.stringify(config));
    await start();
    const full=await ask('first.test',1);
    assert.equal(full,'198.18.0.4');
    await measure(full,15);
    await stop();
    // Continue inside the last legacy /18. A repeated lookup costs no address.
    for (const [third,prefix] of [[200,21],[208,20],[224,19],[248,21]]) {
        dns['fake-ip-range']='198.18.'+third+'.1/'+prefix;
        fs.writeFileSync(file, JSON.stringify(config));
        await start();
        const first=await ask('first.test',1);
        assert.equal(first,'198.18.'+third+'.4');
        assert.equal(await ask('first.test',1),first);
        await measure(first,prefix);
        await stop();
    }
    const sink = await udp(()=>hits.push('bypass'));
    const udpPort = sink.address().port;
    config.proxies=await Promise.all(config.proxies.map(p=>udpMock(p.name,udpPort)));
    for(const list of [dns.nameserver,dns['default-nameserver'],...Object.values(dns['nameserver-policy'])]) {
        for(let i=0;i<list.length;i++)list[i]=list[i].replace('tcp://'+host+':'+dest,'udp://'+host+':'+udpPort);
    }
    hits.length=0;
    fs.writeFileSync(file, JSON.stringify(config));
    await start();
    assert.equal(await ask('udp.private.work.test',16),'lane-0');
    assert.equal(await ask('udp.private.work.test',16),'lane-0');
    assert.equal(await ask('outside.test',16),'lane-8');
    assert.deepEqual(hits,['lane-0','lane-8']);
    console.log('OK: tagged UDP DNS respects priority, cache and catch-all');
    await stop();
    // Closed client selector, separate private probe over the same VPN.
    // The local SOCKS relays record even a single query via an unintended exit.
    const policy = dns['nameserver-policy'];
    const originalPolicy = structuredClone(policy);
    config['proxy-groups'] = [0,1,6].map(id=>({
        name:'guard-lane-'+id,type:'select',proxies:['REJECT','lane-'+id]
    }));
    for (const [key,servers] of Object.entries(policy)) {
        if (!key.endsWith('.fixture.commutator.test'))
            policy[key] = servers.map(s=>s.replace(/#(lane-[016])$/,'#guard-$1'));
    }
    hits.length=0;
    fs.writeFileSync(file, JSON.stringify(config));
    await start();
    // Same order as Independent: verify the local listener, then send two
    // fresh TXT queries concurrently while both client selectors are closed.
    assert.equal(await ask('fixture.commutator.test',1),'192.0.2.17');
    let worst=0;
    for(let i=0;i<10;i++){
        const started=performance.now();
        const pair=await Promise.all([1,6].map(id=>ask('round'+i+'.lane-'+id+'.fixture.commutator.test',16)));
        worst=Math.max(worst,performance.now()-started);
        assert.deepEqual(pair,['lane-1','lane-6']);
        assert.deepEqual(hits.splice(0).sort(),['lane-1','lane-6']);
    }
    assert(worst<2000,'two parallel VPN probes exceeded the service deadline');
    console.log('OK: 10 parallel TXT pairs through closed client selectors, slowest pair (ms):',Math.ceil(worst));
    try { assert.equal(await ask('closed.work.test',16),null); }
    catch(e) {
        if(!['DNS timed out','Empty DNS frame'].includes(e.message) && e.code!=='ECONNRESET')throw e;
    }
    assert.deepEqual(hits,[]);
    assert.equal(await ask('closed.lane-0.fixture.commutator.test',16),'lane-0');
    assert.equal(await ask('independent.test',16),'lane-8');
    assert.deepEqual(hits,['lane-0','lane-8']);
    await stop();
    config['proxy-groups'][0].proxies.reverse();
    fs.writeFileSync(file, JSON.stringify(config));
    await start();
    assert.equal(await ask('open.work.test',16),'lane-0');
    assert.deepEqual(hits,['lane-0','lane-8','lane-0']);
    console.log('OK: independent UDP DNS selector, private probe and unaffected fallback');
    await stop();
    delete config['proxy-groups'];
    dns['nameserver-policy'] = originalPolicy;
    // Force exhaustion rapidly without generating a large burst of test traffic.
    dns['fake-ip-range']='198.19.128.1/28';
    fs.writeFileSync(file,JSON.stringify(config));
    await start();
    const issued=new Set();
    let reused=false;
    for(let i=0;i<32;i++){
        const ip=await ask('pool'+i+'.test',1);
        if(!ip)break;
        if(issued.has(ip)){reused=true;break;}
        issued.add(ip);
    }
    console.log('Small pool unique addresses:',issued.size,'reused before restart:',reused);
} finally {
    await stop();
    for(const s of peers)s.close();
}
