const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');
const topology = require('./topology.json');
const { encode, decode, json } = require('./lib/codec');
const Link = require('./lib/link');
const Router = require('./lib/router');
const Secure = require('./lib/secure');
const pki = require('./lib/pki');
const tls = require('./lib/tls');

const CA_URL = `http://127.0.0.1:${topology.ca.port}`;
const FILES = path.join(__dirname, 'files');
const RECEIVED = path.join(__dirname, 'received');
const TTL = 16;
const ATTACKS = ['mitm', 'tamper', 'replay', 'rogue'];

const sha256 = (buffer) => crypto.createHash('sha256').update(buffer).digest('hex');

class MeshNode {
    constructor(name) {
        this.name = name;
        this.port = topology.nodes[name].port;
        this.neighbors = new Set(topology.links
            .filter((link) => link.includes(name))
            .map((link) => link.find((node) => node !== name)));
        this.links = new Map();
        this.disabled = new Set();
        this.router = new Router(name);
        this.secure = new Secure(this);
        this.attacks = new Set();
        this.seen = new Set();
        this.group = null;
        this.groupKeys = new Map();
        this.waiting = [];
        this.nextId = 1;
        this.routeTimer = null;
    }

    log(text) {
        console.log(text);
    }

    report(kind, data = {}) {
        process.send?.({ type: 'event', node: this.name, kind, data, at: Date.now() });
    }

    async start() {
        this.keys = pki.generateKeys();
        this.root = new crypto.X509Certificate(await (await fetch(`${CA_URL}/root`)).text());
        const response = await fetch(`${CA_URL}/issue`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ name: this.name, csr: pki.createCsr(this.name, this.keys) }),
        });
        if (!response.ok) {
            throw new Error(`CA refused the CSR: ${(await response.json()).error}`);
        }
        this.cert = new crypto.X509Certificate((await response.json()).certificate);
        this.log(`RSA-2048 key pair generated, certificate ${pki.commonName(this.cert.subject)} serial ${this.cert.serialNumber} received from ${pki.commonName(this.cert.issuer)}`);
        await new Promise((resolve) => {
            net.createServer((socket) => this.attach(socket, null)).listen(this.port, '127.0.0.1', resolve);
        });
        this.log(`radio listening on port ${this.port}, neighbours ${[...this.neighbors].sort().join(', ')}, MTU ${topology.radio.mtu} B, ${topology.radio.bitrate} bit/s`);
        this.router.update([]);
        for (const peer of this.neighbors) {
            if (this.name < peer) {
                this.dial(peer);
            }
        }
        this.report('ready', { cert: pki.commonName(this.cert.subject), serial: this.cert.serialNumber });
    }

    dial(peer) {
        if (this.disabled.has(peer) || this.links.has(peer)) {
            return;
        }
        const socket = net.connect(topology.nodes[peer].port, '127.0.0.1');
        socket.once('connect', () => this.attach(socket, peer));
        socket.once('error', () => setTimeout(() => this.dial(peer), 500));
    }

    attach(socket, expected) {
        const link = new Link(socket, topology.radio);
        link.on('packet', (packet) => this.onPacket(link, packet, expected));
        link.on('oversized', (length) => this.log(`frame of ${length} B from ${link.peer ?? 'unknown'} dropped, it is larger than the MTU of ${topology.radio.mtu} B`));
        link.on('transmit', (info) => this.report('hop', info));
        link.on('close', () => this.linkDown(link));
        if (expected) {
            link.send(encode({ t: 'hello', name: this.name }));
        }
    }

    onPacket(link, packet, expected) {
        const { header, body } = decode(packet);
        if (!link.peer) {
            const allowed = header.t === 'hello'
                && this.neighbors.has(header.name)
                && !this.disabled.has(header.name)
                && !this.links.has(header.name)
                && (!expected || expected === header.name);
            if (!allowed) {
                this.log(`radio contact from ${header.name ?? 'unknown'} refused, it is not a neighbour in the topology`);
                link.close();
                return;
            }
            link.peer = header.name;
            if (!expected) {
                link.send(encode({ t: 'hello', name: this.name }));
            }
            this.linkUp(link);
            return;
        }
        if (header.t === 'lsa') {
            return this.onLsa(header.lsa, link.peer);
        }
        if (header.t === 'u') {
            return this.route(header, body, link.peer);
        }
        if (header.t === 'b') {
            return this.onBroadcast(header, body, link.peer);
        }
    }

    linkUp(link) {
        this.links.set(link.peer, link);
        this.log(`link to ${link.peer} is up`);
        this.report('link', { peer: link.peer, up: true });
        for (const lsa of this.router.lsdb.values()) {
            link.send(encode({ t: 'lsa', lsa }), { kind: 'lsa', from: this.name, to: link.peer });
        }
        this.advertise();
    }

    linkDown(link) {
        if (!link.peer || this.links.get(link.peer) !== link) {
            return;
        }
        this.links.delete(link.peer);
        this.log(`link to ${link.peer} is down`);
        this.report('link', { peer: link.peer, up: false });
        this.advertise();
        if (this.name < link.peer) {
            setTimeout(() => this.dial(link.peer), 1000);
        }
    }

    advertise() {
        const { lsa, changed } = this.router.update(this.links.keys());
        this.flood(lsa, null);
        if (changed) {
            this.routesChanged();
        }
    }

    onLsa(lsa, from) {
        const { fresh, changed } = this.router.accept(lsa);
        if (fresh) {
            this.flood(lsa, from);
        }
        if (changed) {
            this.routesChanged();
        }
    }

    flood(lsa, except) {
        for (const [peer, link] of this.links) {
            if (peer !== except) {
                link.send(encode({ t: 'lsa', lsa }), { kind: 'lsa', from: this.name, to: peer });
            }
        }
    }

    routesChanged() {
        clearTimeout(this.routeTimer);
        this.routeTimer = setTimeout(() => {
            const table = this.router.table();
            const text = Object.values(table).map((route) => route.join('-')).join('  ');
            this.log(`routing table: ${text || 'empty'}`);
            this.report('routes', { table });
        }, 400);
    }

    transmit(peer, header, body) {
        const link = this.links.get(peer);
        if (!link) {
            throw new Error(`link to ${peer} is down`);
        }
        const kind = header.t === 'b' ? 'broadcast' : header.p === 'hs' ? header.m : header.p === 'rec' ? `record #${header.seq}` : 'alert';
        const info = link.send(encode(header, body), { kind, from: this.name, to: peer, s: header.s, d: header.d ?? '*', path: header.path });
        this.log(`${header.s === this.name && header.path.length === 1 ? 'send' : 'forward'} ${kind} ${header.s}->${header.d ?? '*'} to ${peer}: ${info.bytes} B in ${info.frames} frames, ${info.airtime} ms on air`);
        return info;
    }

    send(destination, fields, body, source = this.name) {
        const next = this.router.nextHop(destination);
        if (!next || !this.links.has(next)) {
            throw new Error(`no route to ${destination}`);
        }
        const header = { t: 'u', s: source, d: destination, id: this.nextId++, ttl: TTL, path: [this.name], ...fields };
        return this.transmit(next, header, body);
    }

    route(header, body, from) {
        if (header.d === this.name) {
            header.path = [...header.path, this.name];
            return this.secure.receive(header, body);
        }
        if (this.attacks.has('mitm') && header.p === 'hs' && header.m === 'ClientHello') {
            this.log(`[attack] intercepted ClientHello ${header.s}->${header.d}, answering as ${header.d} with my own certificate`);
            return this.secure.receive(header, body, header.d);
        }
        if (this.attacks.has('mitm') && this.secure.sessions.get(header.sid)?.local === header.d) {
            return this.secure.receive(header, body, header.d);
        }
        if (this.attacks.has('tamper') && header.p === 'rec') {
            body = Buffer.from(body);
            body[Math.floor(body.length / 2)] ^= 0x01;
            this.log(`[attack] flipped one bit in record #${header.seq} ${header.s}->${header.d}`);
        }
        if (this.attacks.has('tamper') && header.p === 'hs' && header.m === 'ClientHello') {
            const hello = JSON.parse(body);
            hello.random = crypto.randomBytes(32).toString('base64');
            body = json(hello);
            this.log(`[attack] replaced the client random in ClientHello ${header.s}->${header.d}`);
        }
        header.ttl -= 1;
        if (header.ttl <= 0) {
            this.log(`packet ${header.s}->${header.d} dropped, TTL expired`);
            return;
        }
        const next = this.router.nextHop(header.d);
        if (!next || !this.links.has(next)) {
            this.log(`packet ${header.s}->${header.d} dropped, no route`);
            return;
        }
        header.path = [...header.path, this.name];
        this.transmit(next, header, body);
        if (this.attacks.has('replay') && header.p === 'rec') {
            const copy = { ...header };
            setTimeout(() => {
                this.log(`[attack] replaying a captured copy of record #${copy.seq} ${copy.s}->${copy.d}`);
                if (this.links.has(next)) {
                    this.transmit(next, copy, body);
                }
            }, 1500);
        }
    }

    presentedCertificate() {
        if (this.attacks.has('rogue')) {
            this.rogue ??= pki.selfSigned(this.name, this.keys);
            return this.rogue;
        }
        return this.cert;
    }

    async askCa(cert) {
        const response = await fetch(`${CA_URL}/verify`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ certificate: cert.toString() }),
        });
        return response.json();
    }

    deliver(peer, content, header) {
        const route = header.path.join('-');
        if (content.type === 'chat') {
            this.log(`message from ${peer} over session ${header.sid}: "${content.text}" (route ${route})`);
            this.report('chat', { from: peer, text: content.text, route: header.path });
            return;
        }
        if (content.type === 'file') {
            const data = Buffer.from(content.data, 'base64');
            const target = path.join(RECEIVED, this.name, path.basename(content.name));
            fs.mkdirSync(path.dirname(target), { recursive: true });
            fs.writeFileSync(target, data);
            const hash = sha256(data);
            const intact = hash === content.sha256;
            this.log(`file ${content.name} from ${peer}: ${data.length} B saved to received/${this.name}, SHA-256 ${hash.slice(0, 16)}... ${intact ? 'matches the sender' : 'DIFFERS from the sender'} (route ${route})`);
            this.report('file', { from: peer, name: content.name, bytes: data.length, intact, route: header.path });
            return;
        }
        if (content.type === 'group-key') {
            this.groupKeys.set(`${peer}:${content.id}`, Buffer.from(content.key, 'base64'));
            this.log(`group key ${content.id} for broadcasts from ${peer} received over session ${header.sid}`);
            const waiting = this.waiting.filter((item) => item.header.s === peer && item.header.key === content.id);
            this.waiting = this.waiting.filter((item) => !waiting.includes(item));
            waiting.forEach((item) => this.readBroadcast(item.header, item.body));
        }
    }

    async broadcast(text) {
        const members = [...this.router.routes.keys()];
        if (!this.group) {
            this.group = { id: crypto.randomBytes(3).toString('hex'), key: crypto.randomBytes(32), members: new Set() };
            this.log(`new group key ${this.group.id} for my broadcasts`);
        }
        const fresh = members.filter((peer) => !this.group.members.has(peer));
        const results = await Promise.allSettled(fresh.map(async (peer) => {
            await this.secure.sendRecord(peer, { type: 'group-key', id: this.group.id, key: this.group.key.toString('base64') });
            this.group.members.add(peer);
        }));
        const failed = fresh.filter((peer, index) => results[index].status === 'rejected');
        fresh.forEach((peer, index) => {
            if (results[index].status === 'rejected') {
                this.log(`group key not sent to ${peer}: ${results[index].reason.message}`);
            }
        });
        const id = this.nextId++;
        const header = { t: 'b', s: this.name, id, key: this.group.id, path: [this.name] };
        const body = tls.sealGroup(this.group.key, Buffer.from(`${this.name}|${id}|${this.group.id}`), json({ text }));
        this.seen.add(`${this.name}:${id}`);
        const children = this.router.children(this.name);
        this.log(`broadcast #${id} "${text}" encrypted once with group key ${this.group.id}, spanning tree children: ${children.join(', ') || 'none'}`);
        this.forwardBroadcast(header, body);
        return { id, members: [...this.group.members], failed };
    }

    forwardBroadcast(header, body) {
        for (const child of this.router.children(header.s)) {
            if (this.links.has(child)) {
                this.transmit(child, header, body);
            }
        }
    }

    onBroadcast(header, body, from) {
        const id = `${header.s}:${header.id}`;
        if (this.seen.has(id)) {
            this.log(`duplicate broadcast #${header.id} from ${header.s} via ${from} dropped`);
            return;
        }
        this.seen.add(id);
        header.path = [...header.path, this.name];
        this.readBroadcast(header, body);
        this.forwardBroadcast(header, body);
    }

    readBroadcast(header, body) {
        const key = this.groupKeys.get(`${header.s}:${header.key}`);
        if (!key) {
            if (!this.waiting.some((item) => item.header === header)) {
                this.waiting.push({ header, body });
                setTimeout(() => {
                    if (this.waiting.some((item) => item.header === header)) {
                        this.waiting = this.waiting.filter((item) => item.header !== header);
                        this.log(`broadcast #${header.id} from ${header.s} cannot be read: no group key ${header.key}, this node is not a member`);
                        this.report('broadcast', { from: header.s, id: header.id, read: false, route: header.path });
                    }
                }, 8000);
            }
            return;
        }
        try {
            const { text } = JSON.parse(tls.openGroup(key, Buffer.from(`${header.s}|${header.id}|${header.key}`), body));
            this.log(`broadcast #${header.id} from ${header.s}: "${text}" (route ${header.path.join('-')})`);
            this.report('broadcast', { from: header.s, id: header.id, text, read: true, route: header.path });
        } catch(e) {
            this.log(`broadcast #${header.id} from ${header.s} rejected: authentication tag does not match`);
        }
    }

    cut(peer) {
        this.disabled.add(peer);
        this.links.get(peer)?.close();
        this.log(`radio link to ${peer} switched off`);
    }

    restore(peer) {
        this.disabled.delete(peer);
        this.log(`radio link to ${peer} switched on`);
        if (this.name < peer) {
            this.dial(peer);
        }
    }

    setAttack(mode, on) {
        if (!ATTACKS.includes(mode)) {
            throw new Error(`unknown attack ${mode}`);
        }
        if (on) {
            this.attacks.add(mode);
        } else {
            this.attacks.delete(mode);
        }
        this.log(`[attack] ${mode} ${on ? 'on' : 'off'}`);
        this.report('attack', { attacks: [...this.attacks] });
        return [...this.attacks];
    }

    state() {
        return {
            name: this.name,
            links: [...this.links.keys()],
            disabled: [...this.disabled],
            routes: this.router.table(),
            sessions: this.secure.list(),
            attacks: [...this.attacks],
        };
    }
}

const node = new MeshNode(process.argv[2]);

const commands = {
    handshake: async ({ peer }) => {
        const state = await node.secure.connect(peer, true);
        return { sid: state.sid, ms: Date.now() - state.started };
    },
    chat: ({ peer, text }) => node.secure.sendRecord(peer, { type: 'chat', text }),
    file: ({ peer, name }) => {
        const data = fs.readFileSync(path.join(FILES, path.basename(name)));
        node.log(`sending file ${name} (${data.length} B, SHA-256 ${sha256(data).slice(0, 16)}...) to ${peer}`);
        return node.secure.sendRecord(peer, { type: 'file', name: path.basename(name), data: data.toString('base64'), sha256: sha256(data) });
    },
    broadcast: ({ text }) => node.broadcast(text),
    cut: ({ peer }) => node.cut(peer),
    restore: ({ peer }) => node.restore(peer),
    attack: ({ mode, on }) => node.setAttack(mode, on),
    state: () => node.state(),
};

process.on('message', async (message) => {
    if (message.type !== 'command') {
        return;
    }
    try {
        const result = await commands[message.cmd](message.args ?? {});
        process.send({ type: 'reply', id: message.id, ok: true, result });
    } catch(e) {
        process.send({ type: 'reply', id: message.id, ok: false, error: e.message });
    }
});

node.start().catch((e) => {
    console.error(`start failed: ${e.message}`);
    process.exit(1);
});
