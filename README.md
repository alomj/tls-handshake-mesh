# RGR: TLS handshake simulation in a radio mesh (Node.js)

A certificate authority and seven nodes run as separate processes. The nodes
form a mesh that is not fully connected, talk over a slow radio link with a
small frame size, find routes with a link-state protocol and open TLS-like
secure sessions between any pair of nodes.

```
A ─── B ─── C
│     │      ╲
D ─── E ───── F ─── G
```

## Run

```
npm install
npm start      # CA, seven nodes and the dashboard on http://localhost:3201
npm run demo   # the scripted scenario with 16 checks, log in logs/demo.log
```

Ports: CA 3200, dashboard 3201, nodes 4101-4107 (all on 127.0.0.1). The
topology, the ports, the MTU and the bit rate are in `topology.json`.

## Parts

| File | What it does |
| --- | --- |
| `ca.js` | Certificate authority. Creates the self-signed root "RGR Root CA", issues node certificates from a CSR (`POST /issue`), answers status checks like OCSP (`POST /verify`: good, revoked, unknown, invalid) and revokes certificates (`POST /revoke`). |
| `node.js` | One mesh node. Generates an RSA-2048 key pair, gets its certificate from the CA, opens radio links to its neighbours, routes packets, runs the handshake and the encrypted records, sends broadcasts. |
| `lib/link.js` | Slow radio link over TCP. Packets are cut into frames of at most `mtu` bytes (64 by default) and every frame waits for its air time at `bitrate` bit/s. Larger frames are dropped. Frames are put back together at the next hop. |
| `lib/router.js` | Link-state routing. Every node floods its list of live neighbours (LSA), keeps the database of all LSAs and builds shortest paths with BFS. A link counts only when both ends list it. The same code builds the broadcast spanning tree for any source. |
| `lib/secure.js` | The handshake and the records. |
| `lib/tls.js` | TLS 1.2 PRF on HMAC-SHA256, key derivation, AES-256-GCM, RSA-OAEP for the premaster. |
| `lib/pki.js` | CSR, certificate checks, a self-signed certificate for the rogue test. |
| `cluster.js` | Starts all processes, collects their logs and events, sends commands over IPC. |
| `start.js`, `web/index.html` | Dashboard: topology with packets in flight, routes and sessions, handshake, chat, file and broadcast controls, link on/off, attack switches, certificate revocation, event log. |
| `demo.js` | The scenario below. |

## Handshake

1. ClientHello: client random (32 bytes) and the cipher suite
   `TLS_RSA_WITH_AES_256_GCM_SHA256`.
2. ServerHello: server random (32 bytes) and the X.509 certificate of the
   server node.
3. The client checks the certificate signature against the root certificate,
   the validity dates and the host name `node-x.mesh`, then asks the CA about
   the serial number.
4. ClientKeyExchange: a 48-byte premaster encrypted with the server public
   key (RSA-OAEP, SHA-256). The server decrypts it with its private key.
5. Both sides compute the master secret and the key block with the TLS 1.2
   PRF from the premaster, the client random and the server random: two
   AES-256 keys and two IVs, one pair for each direction.
6. Finished: each side sends "готовий" with `verify_data` (PRF over the
   SHA-256 of all handshake messages), encrypted with its session key.
7. After that every message is an AES-256-GCM record with a sequence number
   in the nonce and in the authenticated data.

Sessions are end to end. The nodes in between only forward the records and
cannot read or change them. A session survives a route change.

## Broadcast

The source creates a group key, sends it to every node over the pairwise
secure sessions, and then sends the message once, encrypted with the group
key, along the BFS spanning tree rooted at the source. Each node reads it and
passes it to its children in that tree. A node without a valid certificate
gets no group key, so it forwards the packet but cannot read it.

## Checks in `npm run demo`

1. Routing converges, every node has routes to the other six.
2. Handshake A → G over four hops.
3. Chat both ways, text file `files/notes.txt` with a SHA-256 check.
4. Handshake D → C.
5. Two broadcasts from A, the second without new handshakes.
6. Link C-F off: the route A → G moves to A-B-E-F-G and the same session keeps
   working, then the link comes back.
7. Rogue certificate on G: refused, not issued by the root.
8. Man in the middle on C: C answers as G with its own valid certificate,
   refused because the host name does not match.
9. Tampering on F: a changed ClientHello fails at Finished, a record with one
   flipped bit fails the GCM tag check.
10. Replay on C: the copy of a record is refused by its sequence number.
11. The CA revokes D: the handshake with D is refused, and D cannot read the
    next broadcast from E.

`data/` (CA key and the list of issued certificates), `received/` and `logs/`
are created at run time and are not part of the repository.
