const crypto = require('crypto');
const { json } = require('./codec');
const pki = require('./pki');
const tls = require('./tls');

const HANDSHAKE_TIMEOUT = 90 * 1000;

const b64 = (buffer) => buffer.toString('base64');
const unb64 = (text) => Buffer.from(text, 'base64');
const short = (buffer) => `${buffer.toString('hex').slice(0, 16)}...`;

class Secure {
    constructor(node) {
        this.node = node;
        this.sessions = new Map();
        this.byPeer = new Map();
        this.pending = new Map();
    }

    connect(peer, fresh = false) {
        if (peer === this.node.name) {
            return Promise.reject(new Error('cannot open a session with itself'));
        }
        if (fresh) {
            this.drop(peer);
        }
        const existing = this.sessions.get(this.byPeer.get(peer));
        if (existing?.ready) {
            return Promise.resolve(existing);
        }
        if (this.pending.has(peer)) {
            return this.pending.get(peer);
        }
        const promise = new Promise((resolve, reject) => {
            const state = {
                sid: crypto.randomBytes(6).toString('hex'),
                peer,
                local: this.node.name,
                role: 'client',
                clientRandom: crypto.randomBytes(32),
                transcript: [],
                started: Date.now(),
                resolve,
                reject,
            };
            state.timer = setTimeout(() => this.fail(state, 'handshake timed out', true), HANDSHAKE_TIMEOUT);
            this.sessions.set(state.sid, state);
            const hello = json({ random: b64(state.clientRandom), suites: [tls.SUITE] });
            state.transcript.push(hello);
            this.node.log(`ClientHello to ${peer}, session ${state.sid}, client random ${short(state.clientRandom)}`);
            this.send(state, { m: 'ClientHello' }, hello);
        });
        const tracked = promise.finally(() => this.pending.delete(peer));
        this.pending.set(peer, tracked);
        return tracked;
    }

    drop(peer) {
        const sid = this.byPeer.get(peer);
        if (sid) {
            this.sessions.delete(sid);
            this.byPeer.delete(peer);
        }
    }

    send(state, fields, body) {
        try {
            this.node.send(state.peer, { p: 'hs', sid: state.sid, ...fields }, body, state.local);
        } catch(e) {
            this.fail(state, e.message, false);
        }
    }

    receive(header, body, local = this.node.name) {
        if (header.p === 'hs') {
            return this.handshake(header, body, local);
        }
        if (header.p === 'rec') {
            return this.record(header, body);
        }
        if (header.p === 'alert') {
            return this.alert(header, body);
        }
    }

    handshake(header, body, local) {
        if (header.m === 'ClientHello') {
            return this.clientHello(header, body, local);
        }
        const state = this.sessions.get(header.sid);
        if (!state || state.peer !== header.s) {
            this.node.log(`${header.m} for unknown session ${header.sid} dropped`);
            return;
        }
        const steps = {
            ServerHello: () => this.serverHello(state, body),
            ClientKeyExchange: () => this.keyExchange(state, body),
            Finished: () => this.finished(state, body),
        };
        try {
            const step = steps[header.m];
            if (step) {
                return Promise.resolve(step()).catch((e) => this.fail(state, e.message, true));
            }
        } catch(e) {
            this.fail(state, e.message, true);
        }
    }

    clientHello(header, body, local) {
        const hello = JSON.parse(body);
        const state = {
            sid: header.sid,
            peer: header.s,
            local,
            role: 'server',
            clientRandom: unb64(hello.random),
            serverRandom: crypto.randomBytes(32),
            transcript: [body],
            started: Date.now(),
        };
        state.timer = setTimeout(() => this.fail(state, 'handshake timed out', false), HANDSHAKE_TIMEOUT);
        this.sessions.set(state.sid, state);
        if (!hello.suites.includes(tls.SUITE)) {
            return this.fail(state, 'no common cipher suite', true);
        }
        const certificate = this.node.presentedCertificate();
        const reply = json({ random: b64(state.serverRandom), suite: tls.SUITE, certificate: b64(certificate.raw) });
        state.transcript.push(reply);
        this.node.log(`ClientHello from ${state.peer}, session ${state.sid}, client random ${short(state.clientRandom)}`);
        this.node.log(`ServerHello to ${state.peer}: server random ${short(state.serverRandom)}, certificate ${pki.commonName(certificate.subject)} (${certificate.raw.length} B DER)`);
        this.send(state, { m: 'ServerHello' }, reply);
    }

    async serverHello(state, body) {
        if (state.role !== 'client' || state.serverRandom) {
            return;
        }
        const hello = JSON.parse(body);
        state.transcript.push(body);
        state.serverRandom = unb64(hello.random);
        const cert = new crypto.X509Certificate(unb64(hello.certificate));
        this.node.log(`ServerHello from ${state.peer}: server random ${short(state.serverRandom)}, certificate ${pki.commonName(cert.subject)} issued by ${pki.commonName(cert.issuer)}`);
        const check = pki.checkCertificate(cert, this.node.root, state.peer);
        if (!check.ok) {
            return this.fail(state, check.reason, true);
        }
        this.node.log(`certificate signature checked with the root certificate, host ${pki.hostName(state.peer)} matches, valid until ${cert.validTo}`);
        const status = await this.node.askCa(cert);
        if (status.status !== 'good') {
            return this.fail(state, `CA reports the certificate as ${status.status}${status.reason ? `: ${status.reason}` : ''}`, true);
        }
        this.node.log(`CA confirms serial ${status.serial}: good`);
        const premaster = tls.newPremaster();
        const encrypted = tls.encryptPremaster(cert.publicKey, premaster);
        const exchange = json({ premaster: b64(encrypted) });
        state.transcript.push(exchange);
        Object.assign(state, tls.deriveKeys(premaster, state.clientRandom, state.serverRandom));
        this.node.log(`ClientKeyExchange to ${state.peer}: premaster ${short(premaster)} encrypted with the server public key, RSA-OAEP ${encrypted.length} B`);
        this.send(state, { m: 'ClientKeyExchange' }, exchange);
        this.node.log(`session keys derived from client random, server random and premaster: master ${short(state.master)}, client key ${short(state.clientKey)}`);
        this.sendFinished(state, 'client finished', state.clientKey, state.clientIv);
    }

    keyExchange(state, body) {
        if (state.role !== 'server' || state.master) {
            return;
        }
        state.transcript.push(body);
        const { premaster: encrypted } = JSON.parse(body);
        let premaster;
        try {
            premaster = tls.decryptPremaster(this.node.keys.privateKey, unb64(encrypted));
        } catch(e) {
            return this.fail(state, 'premaster does not decrypt with the private key', true);
        }
        Object.assign(state, tls.deriveKeys(premaster, state.clientRandom, state.serverRandom));
        this.node.log(`ClientKeyExchange from ${state.peer}: premaster ${short(premaster)} decrypted with the private key`);
        this.node.log(`session keys derived from client random, server random and premaster: master ${short(state.master)}, client key ${short(state.clientKey)}`);
    }

    sendFinished(state, label, key, iv) {
        const verify = tls.verifyData(state.master, label, state.transcript);
        const plaintext = json({ msg: 'готовий', verify: b64(verify) });
        const sealed = tls.seal(key, iv, 0, Buffer.from(`${state.sid}|hs|0`), plaintext);
        state.transcript.push(plaintext);
        this.node.log(`Finished to ${state.peer}: "готовий" with verify_data ${verify.toString('hex')}, encrypted with the session key (${sealed.length} B)`);
        this.send(state, { m: 'Finished' }, sealed);
    }

    finished(state, body) {
        if (!state.master || state.ready) {
            return;
        }
        const server = state.role === 'server';
        const [key, iv, label] = server
            ? [state.clientKey, state.clientIv, 'client finished']
            : [state.serverKey, state.serverIv, 'server finished'];
        let plaintext;
        try {
            plaintext = tls.open(key, iv, 0, Buffer.from(`${state.sid}|hs|0`), body);
        } catch(e) {
            return this.fail(state, 'Finished does not decrypt, both sides derived different keys, so the handshake was altered', true);
        }
        const message = JSON.parse(plaintext);
        const expected = tls.verifyData(state.master, label, state.transcript);
        const received = unb64(message.verify);
        if (message.msg !== 'готовий' || received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
            return this.fail(state, 'Finished verify_data does not match the handshake transcript', true);
        }
        state.transcript.push(plaintext);
        this.node.log(`Finished from ${state.peer} decrypted: "${message.msg}", verify_data ${received.toString('hex')} matches the transcript`);
        if (server) {
            this.sendFinished(state, 'server finished', state.serverKey, state.serverIv);
        }
        this.established(state);
    }

    established(state) {
        clearTimeout(state.timer);
        state.ready = true;
        state.sendSeq = 1;
        state.recvSeq = 1;
        const [sendKey, sendIv, recvKey, recvIv] = state.role === 'client'
            ? [state.clientKey, state.clientIv, state.serverKey, state.serverIv]
            : [state.serverKey, state.serverIv, state.clientKey, state.clientIv];
        Object.assign(state, { sendKey, sendIv, recvKey, recvIv });
        if (state.local === this.node.name) {
            this.byPeer.set(state.peer, state.sid);
        }
        const ms = Date.now() - state.started;
        this.node.log(`secure session ${state.sid} with ${state.peer} established in ${(ms / 1000).toFixed(1)} s, ${tls.SUITE}`);
        this.node.report('session', { peer: state.peer, sid: state.sid, role: state.role, state: 'established', ms });
        state.resolve?.(state);
    }

    fail(state, reason, notify) {
        if (!this.sessions.has(state.sid)) {
            return;
        }
        clearTimeout(state.timer);
        this.sessions.delete(state.sid);
        if (this.byPeer.get(state.peer) === state.sid) {
            this.byPeer.delete(state.peer);
        }
        this.node.log(`handshake with ${state.peer} aborted: ${reason}`);
        this.node.report('session', { peer: state.peer, sid: state.sid, role: state.role, state: 'failed', reason });
        if (notify) {
            try {
                this.node.send(state.peer, { p: 'alert', sid: state.sid }, json({ reason }), state.local);
            } catch(e) {
                this.node.log(`alert to ${state.peer} not sent: ${e.message}`);
            }
        }
        state.reject?.(new Error(reason));
    }

    alert(header, body) {
        const state = this.sessions.get(header.sid);
        const { reason } = JSON.parse(body);
        if (!state) {
            this.node.log(`alert from ${header.s}: ${reason}`);
            return;
        }
        this.fail(state, `${header.s} sent an alert: ${reason}`, false);
    }

    async sendRecord(peer, content) {
        const state = await this.connect(peer);
        const seq = state.sendSeq++;
        const plaintext = json(content);
        const sealed = tls.seal(state.sendKey, state.sendIv, seq, Buffer.from(`${state.sid}|rec|${seq}`), plaintext);
        this.node.send(peer, { p: 'rec', sid: state.sid, seq }, sealed);
        return { sid: state.sid, seq, plaintext: plaintext.length, ciphertext: sealed.length };
    }

    record(header, body) {
        const state = this.sessions.get(header.sid);
        if (!state?.ready) {
            this.node.log(`record #${header.seq} for unknown session ${header.sid} dropped`);
            return;
        }
        if (header.seq < state.recvSeq) {
            this.node.log(`record #${header.seq} from ${header.s} rejected: sequence number already used, this is a replay`);
            this.node.report('rejected', { peer: header.s, seq: header.seq, reason: 'replay' });
            return;
        }
        let plaintext;
        try {
            plaintext = tls.open(state.recvKey, state.recvIv, header.seq, Buffer.from(`${state.sid}|rec|${header.seq}`), body);
        } catch(e) {
            this.node.log(`record #${header.seq} from ${header.s} rejected: AES-GCM authentication tag does not match, the ciphertext was changed on the way`);
            this.node.report('rejected', { peer: header.s, seq: header.seq, reason: 'tag' });
            return;
        }
        state.recvSeq = header.seq + 1;
        this.node.deliver(state.peer, JSON.parse(plaintext), header);
    }

    list() {
        return [...this.sessions.values()]
            .filter((state) => state.local === this.node.name)
            .map((state) => ({ peer: state.peer, sid: state.sid, role: state.role, ready: Boolean(state.ready) }));
    }
}

module.exports = Secure;
