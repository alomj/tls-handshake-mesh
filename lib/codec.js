const encode = (header, body = Buffer.alloc(0)) => {
    const head = Buffer.from(JSON.stringify(header));
    const size = Buffer.alloc(2);
    size.writeUInt16BE(head.length);
    return Buffer.concat([size, head, body]);
};

const decode = (packet) => {
    const size = packet.readUInt16BE(0);
    return {
        header: JSON.parse(packet.subarray(2, 2 + size).toString()),
        body: packet.subarray(2 + size),
    };
};

const json = (value) => Buffer.from(JSON.stringify(value));

module.exports = { encode, decode, json };
