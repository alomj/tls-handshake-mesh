const { fork } = require('child_process');
const { EventEmitter } = require('events');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const topology = require('./topology.json');

const CA_URL = `http://127.0.0.1:${topology.ca.port}`;
const NAMES = Object.keys(topology.nodes);
const LOGS = path.join(__dirname, 'logs');
const COLORS = { CA: 37, A: 31, B: 32, C: 33, D: 34, E: 35, F: 36, G: 91 };

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const clock = (at) => new Date(at).toTimeString().slice(0, 8) + `.${String(at % 1000).padStart(3, '0')}`;

class Cluster extends EventEmitter {
    constructor({ logName = 'run.log', quiet = false } = {}) {
        super();
        this.children = new Map();
        this.pending = new Map();
        this.nextId = 1;
        this.quiet = quiet;
        this.state = { links: {}, routes: {}, sessions: [], attacks: {}, certificates: {} };
        this.history = [];
        fs.mkdirSync(LOGS, { recursive: true });
        this.logFile = fs.createWriteStream(path.join(LOGS, logName));
    }

    print(node, text, at = Date.now()) {
        const line = `${clock(at)} [${node}] ${text}`;
        this.logFile.write(`${line}\n`);
        if (!this.quiet) {
            console.log(`\x1b[2m${clock(at)}\x1b[0m \x1b[${COLORS[node] ?? 37}m[${node}]\x1b[0m ${text}`);
        }
        this.push({ type: 'log', node, text, at });
    }

    note(text) {
        const at = Date.now();
        this.logFile.write(`${clock(at)} ${text}\n`);
        if (!this.quiet) {
            console.log(`\n\x1b[1m${text}\x1b[0m`);
        }
        this.push({ type: 'note', text, at });
    }

    push(entry) {
        this.history.push(entry);
        if (this.history.length > 3000) {
            this.history.shift();
        }
        this.emit('entry', entry);
    }

    spawn(name, file, args) {
        const child = fork(path.join(__dirname, file), args, { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
        this.children.set(name, child);
        for (const stream of [child.stdout, child.stderr]) {
            readline.createInterface({ input: stream }).on('line', (line) => this.print(name, line));
        }
        child.on('message', (message) => this.onMessage(name, message));
        child.on('exit', (code) => {
            if (!this.stopping) {
                this.print(name, `process exited with code ${code}`);
            }
        });
    }

    onMessage(name, message) {
        if (message.type === 'reply') {
            const pending = this.pending.get(message.id);
            if (pending) {
                this.pending.delete(message.id);
                clearTimeout(pending.timer);
                message.ok ? pending.resolve(message.result) : pending.reject(new Error(message.error));
            }
            return;
        }
        if (message.type !== 'event') {
            return;
        }
        const { kind, data } = message;
        if (kind === 'ready') {
            this.state.certificates[name] = data;
        }
        if (kind === 'link') {
            const key = [name, data.peer].sort().join('-');
            this.state.links[key] = { ...this.state.links[key], [name]: data.up };
        }
        if (kind === 'routes') {
            this.state.routes[name] = data.table;
        }
        if (kind === 'attack') {
            this.state.attacks[name] = data.attacks;
        }
        if (kind === 'session' && data.state === 'established' && data.role === 'client') {
            this.state.sessions = this.state.sessions.filter((item) => !(item.client === name && item.server === data.peer));
            this.state.sessions.push({ client: name, server: data.peer, sid: data.sid, ms: data.ms });
        }
        const entry = { type: 'event', node: name, kind, data, at: message.at };
        if (kind !== 'hop') {
            this.history.push(entry);
        }
        this.emit('entry', entry);
    }

    expect(predicate, timeout = 60000) {
        return new Promise((resolve, reject) => {
            const listener = (entry) => {
                if (predicate(entry)) {
                    clearTimeout(timer);
                    this.off('entry', listener);
                    resolve(entry);
                }
            };
            const timer = setTimeout(() => {
                this.off('entry', listener);
                reject(new Error('expected event did not arrive'));
            }, timeout);
            this.on('entry', listener);
        });
    }

    command(node, cmd, args = {}) {
        const child = this.children.get(node);
        if (!child) {
            return Promise.reject(new Error(`unknown node ${node}`));
        }
        const id = this.nextId++;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pending.delete(id);
                reject(new Error(`${node} did not answer ${cmd}`));
            }, 180 * 1000);
            this.pending.set(id, { resolve, reject, timer });
            child.send({ type: 'command', id, cmd, args });
        });
    }

    async ca(route, body) {
        const response = await fetch(`${CA_URL}${route}`, body
            ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }
            : undefined);
        return response.json();
    }

    async cut(a, b) {
        await Promise.all([this.command(a, 'cut', { peer: b }), this.command(b, 'cut', { peer: a })]);
    }

    async restore(a, b) {
        await Promise.all([this.command(a, 'restore', { peer: b }), this.command(b, 'restore', { peer: a })]);
    }

    converged() {
        return NAMES.every((name) => Object.keys(this.state.routes[name] ?? {}).length === NAMES.length - 1);
    }

    async waitFor(check, timeout, what) {
        const started = Date.now();
        while (!check()) {
            if (Date.now() - started > timeout) {
                throw new Error(`timed out waiting for ${what}`);
            }
            await sleep(100);
        }
    }

    async start() {
        this.spawn('CA', 'ca.js', []);
        const started = Date.now();
        while (true) {
            try {
                await fetch(`${CA_URL}/root`);
                break;
            } catch(e) {
                if (Date.now() - started > 10000) {
                    throw new Error('CA did not start');
                }
                await sleep(200);
            }
        }
        for (const name of NAMES) {
            this.spawn(name, 'node.js', [name]);
        }
        await this.waitFor(() => this.converged(), 60000, 'routing to converge');
        await sleep(600);
    }

    stop() {
        this.stopping = true;
        for (const child of this.children.values()) {
            child.kill();
        }
        this.logFile.end();
    }
}

module.exports = { Cluster, NAMES, sleep };
