const { Cluster, NAMES, sleep } = require('./cluster');

const cluster = new Cluster({ logName: 'demo.log' });
const checks = [];

const check = (title, ok, detail) => {
    checks.push({ title, ok, detail });
    cluster.note(`${ok ? 'PASS' : 'FAIL'} ${title}${detail ? `: ${detail}` : ''}`);
};

const event = (node, kind, test = () => true) => (entry) => entry.type === 'event'
    && entry.node === node
    && entry.kind === kind
    && test(entry.data);

const refused = async (promise) => {
    try {
        await promise;
        return null;
    } catch(e) {
        return e.message;
    }
};

const routeTo = (from, to) => cluster.state.routes[from]?.[to]?.join('-');

const scenario = async () => {
    cluster.note('Step 0. CA, seven nodes and link-state routing');
    await cluster.start();
    check('routing converged, every node has a route to the six others', cluster.converged(), `A->G ${routeTo('A', 'G')}`);

    cluster.note('Step 1. Handshake A -> G over four radio hops');
    const handshake = await cluster.command('A', 'handshake', { peer: 'G' });
    check('A and G established a session', Boolean(handshake.sid), `session ${handshake.sid} in ${(handshake.ms / 1000).toFixed(1)} s`);

    cluster.note('Step 2. Chat over the session');
    let got = cluster.expect(event('G', 'chat'));
    await cluster.command('A', 'chat', { peer: 'G', text: 'Привіт, G! Як чути?' });
    let message = await got;
    got = cluster.expect(event('A', 'chat'));
    await cluster.command('G', 'chat', { peer: 'A', text: 'Чути добре, канал зашифрований.' });
    await got;
    check('chat in both directions', true, `route ${message.data.route.join('-')}`);

    cluster.note('Step 3. Text file A -> G');
    got = cluster.expect(event('G', 'file'));
    await cluster.command('A', 'file', { peer: 'G', name: 'notes.txt' });
    const file = await got;
    check('file arrived intact', file.data.intact, `${file.data.bytes} B, SHA-256 matches`);

    cluster.note('Step 4. Handshake between another pair, D -> C');
    const other = await cluster.command('D', 'handshake', { peer: 'C' });
    check('D and C established a session', Boolean(other.sid), `route ${routeTo('D', 'C')}`);

    cluster.note('Step 5. Broadcast from A over the spanning tree');
    const others = NAMES.filter((name) => name !== 'A');
    let all = Promise.all(others.map((name) => cluster.expect(event(name, 'broadcast', (data) => data.from === 'A'))));
    const sent = await cluster.command('A', 'broadcast', { text: 'Всім вузлам: перевірка зв\'язку' });
    let heard = await all;
    check('all six nodes read the broadcast', heard.every((entry) => entry.data.read), heard.map((entry) => entry.data.route.join('-')).join(', '));

    cluster.note('Step 6. Second broadcast reuses the group key, one packet per tree link');
    all = Promise.all(others.map((name) => cluster.expect(event(name, 'broadcast', (data) => data.from === 'A' && data.id !== sent.id))));
    await cluster.command('A', 'broadcast', { text: 'Друге повідомлення без нових рукостискань' });
    heard = await all;
    check('second broadcast read by all six', heard.every((entry) => entry.data.read));

    cluster.note('Step 7. Link C-F goes down, the route to G changes');
    const before = routeTo('A', 'G');
    await cluster.cut('C', 'F');
    await cluster.waitFor(() => routeTo('A', 'G') === 'A-B-E-F-G' && routeTo('B', 'G') === 'B-E-F-G' && routeTo('G', 'A') === 'G-F-E-B-A', 20000, 'routes via E');
    got = cluster.expect(event('G', 'chat'));
    await cluster.command('A', 'chat', { peer: 'G', text: 'Лінк C-F впав, іду через E' });
    message = await got;
    check('same session keeps working on the new route', message.data.route.join('-') === 'A-B-E-F-G', `before ${before}, now ${message.data.route.join('-')}`);
    await cluster.restore('C', 'F');
    await cluster.waitFor(() => routeTo('A', 'G') === before && routeTo('G', 'A') === 'G-F-C-B-A' && routeTo('B', 'G') === 'B-C-F-G', 20000, 'the old route');
    check('link C-F restored', true, `A->G ${routeTo('A', 'G')}`);

    cluster.note('Step 8. Rogue certificate: G presents a self-signed certificate');
    await cluster.command('G', 'attack', { mode: 'rogue', on: true });
    let reason = await refused(cluster.command('B', 'handshake', { peer: 'G' }));
    check('B refuses the self-signed certificate', Boolean(reason), reason);
    await cluster.command('G', 'attack', { mode: 'rogue', on: false });

    cluster.note('Step 9. Man in the middle: C answers a ClientHello meant for G');
    await cluster.command('C', 'attack', { mode: 'mitm', on: true });
    reason = await refused(cluster.command('A', 'handshake', { peer: 'G' }));
    check('A refuses the certificate of C presented as G', Boolean(reason), reason);
    await cluster.command('C', 'attack', { mode: 'mitm', on: false });

    cluster.note('Step 10. Tampering: F changes the ClientHello and the records it forwards');
    await cluster.command('F', 'attack', { mode: 'tamper', on: true });
    reason = await refused(cluster.command('B', 'handshake', { peer: 'G' }));
    check('handshake with a changed ClientHello fails at Finished', Boolean(reason), reason);
    await cluster.command('F', 'attack', { mode: 'tamper', on: false });
    await cluster.command('A', 'handshake', { peer: 'G' });
    await cluster.command('F', 'attack', { mode: 'tamper', on: true });
    got = cluster.expect(event('G', 'rejected', (data) => data.reason === 'tag'));
    await cluster.command('A', 'chat', { peer: 'G', text: 'Цей запис зіпсує F' });
    await got;
    check('G rejects the record with a flipped bit', true, 'AES-GCM tag mismatch');
    await cluster.command('F', 'attack', { mode: 'tamper', on: false });

    cluster.note('Step 11. Replay: C sends a captured record a second time');
    await cluster.command('C', 'attack', { mode: 'replay', on: true });
    got = cluster.expect(event('G', 'chat'));
    const replay = cluster.expect(event('G', 'rejected', (data) => data.reason === 'replay'));
    await cluster.command('A', 'chat', { peer: 'G', text: 'Цей запис C повторить' });
    await got;
    await replay;
    check('G accepts the record once and rejects the copy', true, 'sequence number already used');
    await cluster.command('C', 'attack', { mode: 'replay', on: false });

    cluster.note('Step 12. The CA revokes the certificate of D');
    const revoked = await cluster.ca('/revoke', { name: 'D' });
    reason = await refused(cluster.command('A', 'handshake', { peer: 'D' }));
    check('A refuses the revoked certificate of D', Boolean(reason), reason ?? `revoked ${revoked.revoked.join(', ')}`);

    cluster.note('Step 13. Broadcast from E: D gets the packet but has no group key');
    const readers = NAMES.filter((name) => name !== 'E');
    all = Promise.all(readers.map((name) => cluster.expect(event(name, 'broadcast', (data) => data.from === 'E'), 30000)));
    const result = await cluster.command('E', 'broadcast', { text: 'Повідомлення для перевірених вузлів' });
    heard = await all;
    const outsider = heard.find((entry) => entry.node === 'D');
    check('D cannot read the broadcast, the other five can', !outsider.data.read && heard.filter((entry) => entry.data.read).length === 5, `group key not sent to ${result.failed.join(', ')}`);

    await sleep(500);
    const passed = checks.filter((item) => item.ok).length;
    cluster.note(`Summary: ${passed} of ${checks.length} checks passed`);
    return passed === checks.length;
};

scenario()
    .then((ok) => {
        cluster.stop();
        setTimeout(() => process.exit(ok ? 0 : 1), 300);
    })
    .catch((e) => {
        cluster.note(`demo stopped: ${e.message}`);
        cluster.stop();
        setTimeout(() => process.exit(1), 300);
    });
