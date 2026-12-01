const express = require('express');
const fs = require('fs');
const path = require('path');
const topology = require('./topology.json');
const { Cluster } = require('./cluster');

const port = Number(process.env.PORT || topology.dashboard.port);
const FILES = path.join(__dirname, 'files');

const cluster = new Cluster();
cluster.setMaxListeners(100);

const app = express();
app.use(express.json());

app.get('/', (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.sendFile(path.join(__dirname, 'web', 'index.html'));
});

app.get('/api/topology', async (req, res) => {
    const certificates = await cluster.ca('/certificates').catch(() => ({}));
    res.json({ topology, state: cluster.state, files: fs.readdirSync(FILES), certificates });
});

app.get('/api/events', (req, res) => {
    res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-store',
        Connection: 'keep-alive',
    });
    const send = (entry) => res.write(`data: ${JSON.stringify(entry)}\n\n`);
    cluster.history.forEach(send);
    res.write('event: synced\ndata: {}\n\n');
    cluster.on('entry', send);
    req.on('close', () => cluster.off('entry', send));
});

app.post('/api/command', async (req, res) => {
    const { node, cmd, args } = req.body;
    try {
        res.json({ ok: true, result: await cluster.command(node, cmd, args) });
    } catch(e) {
        res.status(400).json({ ok: false, error: e.message });
    }
});

app.post('/api/link', async (req, res) => {
    const { a, b, up } = req.body;
    try {
        await (up ? cluster.restore(a, b) : cluster.cut(a, b));
        res.json({ ok: true });
    } catch(e) {
        res.status(400).json({ ok: false, error: e.message });
    }
});

app.post('/api/revoke', async (req, res) => {
    const result = await cluster.ca('/revoke', { name: req.body.name });
    cluster.note(`CA revoked the certificate of ${req.body.name}`);
    res.json({ ok: true, result });
});

cluster.start()
    .then(() => {
        app.listen(port, '127.0.0.1', () => cluster.note(`dashboard on http://localhost:${port}`));
    })
    .catch((e) => {
        cluster.note(`start failed: ${e.message}`);
        cluster.stop();
        process.exit(1);
    });

for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => {
        cluster.stop();
        process.exit(0);
    });
}
