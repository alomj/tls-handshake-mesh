const { EventEmitter } = require('events');

const FRAME_HEADER = 8;
const LENGTH_PREFIX = 2;

class Link extends EventEmitter {
    #socket;
    #radio;
    #queue = [];
    #sending = false;
    #buffer = Buffer.alloc(0);
    #nextPacket = 1;
    #partial = new Map();
    #closed = false;

    constructor(socket, radio) {
        super();
        this.#socket = socket;
        this.#radio = radio;
        this.peer = null;
        socket.setNoDelay(true);
        socket.on('data', (chunk) => this.#receive(chunk));
        socket.on('close', () => this.#close());
        socket.on('error', () => {});
    }

    airtime(bytes) {
        return Math.ceil((bytes + LENGTH_PREFIX) * 8 * 1000 / this.#radio.bitrate);
    }

    send(packet, meta = {}) {
        const chunk = this.#radio.mtu - FRAME_HEADER;
        const count = Math.max(1, Math.ceil(packet.length / chunk));
        const id = this.#nextPacket++;
        const frames = [];
        for (let index = 0; index < count; index++) {
            const header = Buffer.alloc(FRAME_HEADER);
            header.writeUInt32BE(id, 0);
            header.writeUInt16BE(index, 4);
            header.writeUInt16BE(count, 6);
            frames.push(Buffer.concat([header, packet.subarray(index * chunk, (index + 1) * chunk)]));
        }
        const airtime = frames.reduce((sum, frame) => sum + this.airtime(frame.length), 0);
        const info = { ...meta, bytes: packet.length, frames: count, airtime };
        if (!this.#closed) {
            this.#queue.push({ frames, info });
            this.#pump();
        }
        return info;
    }

    close() {
        this.#socket.destroy();
        this.#close();
    }

    #pump() {
        if (this.#sending || this.#queue.length === 0 || this.#closed) {
            return;
        }
        this.#sending = true;
        const { frames, info } = this.#queue.shift();
        this.emit('transmit', info);
        const next = (index) => {
            if (this.#closed) {
                return;
            }
            if (index === frames.length) {
                this.#sending = false;
                this.#pump();
                return;
            }
            const frame = frames[index];
            setTimeout(() => {
                const length = Buffer.alloc(LENGTH_PREFIX);
                length.writeUInt16BE(frame.length);
                this.#socket.write(Buffer.concat([length, frame]));
                next(index + 1);
            }, this.airtime(frame.length));
        };
        next(0);
    }

    #receive(chunk) {
        this.#buffer = Buffer.concat([this.#buffer, chunk]);
        while (this.#buffer.length >= LENGTH_PREFIX) {
            const length = this.#buffer.readUInt16BE(0);
            if (this.#buffer.length < LENGTH_PREFIX + length) {
                return;
            }
            const frame = this.#buffer.subarray(LENGTH_PREFIX, LENGTH_PREFIX + length);
            this.#buffer = this.#buffer.subarray(LENGTH_PREFIX + length);
            if (length > this.#radio.mtu || length < FRAME_HEADER) {
                this.emit('oversized', length);
                continue;
            }
            this.#frame(frame);
        }
    }

    #frame(frame) {
        const id = frame.readUInt32BE(0);
        const index = frame.readUInt16BE(4);
        const count = frame.readUInt16BE(6);
        let entry = this.#partial.get(id);
        if (!entry) {
            entry = { parts: new Array(count), left: count };
            this.#partial.set(id, entry);
        }
        if (index < count && !entry.parts[index]) {
            entry.parts[index] = Buffer.from(frame.subarray(FRAME_HEADER));
            entry.left -= 1;
        }
        if (entry.left === 0) {
            this.#partial.delete(id);
            this.emit('packet', Buffer.concat(entry.parts));
        }
    }

    #close() {
        if (this.#closed) {
            return;
        }
        this.#closed = true;
        this.#queue = [];
        this.emit('close');
    }
}

module.exports = Link;
