class Router {
    constructor(self) {
        this.self = self;
        this.seq = Date.now();
        this.lsdb = new Map();
        this.routes = new Map();
    }

    update(neighbors) {
        this.seq += 1;
        const lsa = { origin: this.self, seq: this.seq, neighbors: [...neighbors].sort() };
        this.lsdb.set(this.self, lsa);
        return { lsa, changed: this.compute() };
    }

    accept(lsa) {
        const known = this.lsdb.get(lsa.origin);
        if (lsa.origin === this.self || (known && known.seq >= lsa.seq)) {
            return { fresh: false, changed: false };
        }
        this.lsdb.set(lsa.origin, lsa);
        return { fresh: true, changed: this.compute() };
    }

    adjacent(node) {
        const lsa = this.lsdb.get(node);
        if (!lsa) {
            return [];
        }
        return lsa.neighbors.filter((peer) => this.lsdb.get(peer)?.neighbors.includes(node));
    }

    tree(root) {
        const parent = new Map([[root, null]]);
        const queue = [root];
        while (queue.length > 0) {
            const node = queue.shift();
            for (const peer of this.adjacent(node)) {
                if (!parent.has(peer)) {
                    parent.set(peer, node);
                    queue.push(peer);
                }
            }
        }
        return parent;
    }

    compute() {
        const parent = this.tree(this.self);
        const routes = new Map();
        for (const node of [...parent.keys()].sort()) {
            if (node === this.self) {
                continue;
            }
            const path = [node];
            while (parent.get(path[0]) !== null) {
                path.unshift(parent.get(path[0]));
            }
            routes.set(node, path);
        }
        const changed = JSON.stringify([...this.routes]) !== JSON.stringify([...routes]);
        this.routes = routes;
        return changed;
    }

    nextHop(destination) {
        return this.routes.get(destination)?.[1];
    }

    children(root) {
        return [...this.tree(root)]
            .filter(([, parent]) => parent === this.self)
            .map(([node]) => node);
    }

    table() {
        return Object.fromEntries([...this.routes].map(([node, path]) => [node, path]));
    }
}

module.exports = Router;
