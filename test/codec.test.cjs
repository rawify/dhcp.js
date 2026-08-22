const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { SequentialBuffer } = require('../dist/cjs/sequential-buffer.js');
const { createOptionRegistry } = require('../dist/cjs/options.js');
const protocol = require('../dist/cjs/protocol.js');
const tools = require('../dist/cjs/tools.js');

describe('SequentialBuffer', () => {

    it('round-trips primitive values and addresses', () => {

        const buffer = new SequentialBuffer(null, 128);

        buffer.addUInt8(255);
        buffer.addInt16(-1234);
        buffer.addUInt32(0xfedcba98);
        buffer.addASCII('dhcp');
        buffer.addIP('192.168.1.2');
        buffer.addMac('01:02:03:04:05:06');

        buffer._r = 0;
        assert.equal(buffer.getUInt8(), 255);
        assert.equal(buffer.getInt16(), -1234);
        assert.equal(buffer.getUInt32(), 0xfedcba98);
        assert.equal(buffer.getASCII(4), 'dhcp');
        assert.equal(buffer.getIP(), '192.168.1.2');
        assert.equal(buffer.getMAC(1, 6), '01-02-03-04-05-06');
    });

    it('round-trips all legacy option value shapes', () => {

        const buffer = new SequentialBuffer(null, 256);

        buffer.addOptions({
            1: '255.255.255.0',
            3: ['10.0.0.1'],
            25: [576, 1500],
            53: 1,
            56: 'hello',
            80: true,
            145: [1, 2, 3],
        });
        buffer.addUInt8(255);
        buffer._r = 0;
        assert.deepEqual(buffer.getOptions(), {
            1: '255.255.255.0',
            3: ['10.0.0.1'],
            25: [576, 1500],
            53: 1,
            56: 'hello',
            80: true,
            145: [1, 2, 3],
        });
    });

    it('rejects truncated input', () => {

        const buffer = new SequentialBuffer(Buffer.from([1]));

        assert.throws(() => buffer.getUInt16(), /Unexpected end/);
    });

    it('preserves unknown options as raw bytes without warnings', () => {

        const originalWarn = console.warn;
        const originalError = console.error;
        const messages = [];

        console.warn = (...values) => messages.push(values);
        console.error = (...values) => messages.push(values);

        let decoded;

        try {
            const input = new SequentialBuffer(Buffer.from([128, 2, 0xaa, 0xbb, 209, 3, 1, 2, 3, 255]));

            decoded = input.getOptions();
        } finally {
            console.warn = originalWarn;
            console.error = originalError;
        }
        assert.deepEqual(messages, []);
        assert.deepEqual(decoded, {
            128: Uint8Array.from([0xaa, 0xbb]),
            209: Uint8Array.from([1, 2, 3]),
        });

        const output = new SequentialBuffer(null, 16);

        output.addOptions(decoded);
        output.addUInt8(255);
        assert.deepEqual(output.toBuffer(), Buffer.from([128, 2, 0xaa, 0xbb, 209, 3, 1, 2, 3, 255]));
    });

    it('concatenates repeated unknown options', () => {

        const input = new SequentialBuffer(Buffer.from([128, 2, 1, 2, 128, 2, 3, 4, 255]));

        assert.deepEqual(input.getOptions()[128], Uint8Array.from([1, 2, 3, 4]));
    });

    it('accepts every private-use option from 224 through 254', () => {

        const bytes = [];

        for (let code = 224; code <= 254; code += 1) {
            bytes.push(code, 1, code & 0xff);
        }
        bytes.push(255);

        const decoded = new SequentialBuffer(Buffer.from(bytes)).getOptions();

        assert.deepEqual(decoded[249], Uint8Array.from([249]));
        assert.equal(Object.keys(decoded).length, 31);

        const output = new SequentialBuffer(null, 128);

        output.addOptions(decoded);
        output.addUInt8(255);
        assert.deepEqual(output.toBuffer(), Buffer.from(bytes));
    });

    it('uses an immutable custom option registry', () => {

        const registry = createOptionRegistry({
            209: {
                name: 'PXELINUX Config File',
                type: 'ASCII',
            },
        });
        const input = new SequentialBuffer(Buffer.from([209, 8, ...Buffer.from('menu.c32'), 255]));

        assert.equal(input.getOptions(registry)[209], 'menu.c32');

        const output = new SequentialBuffer(null, 16);

        output.addOptions({ 209: 'menu.c32' }, registry);
        assert.deepEqual(output.toBuffer(), Buffer.from([209, 8, ...Buffer.from('menu.c32')]));
        assert.equal(Object.isFrozen(registry), true);
        assert.equal(Object.isFrozen(registry[209]), true);
        assert.throws(() => createOptionRegistry({
            53: {
                name: 'Replacement',
                type: 'ASCII',
            },
        }), /already defined/);
    });

    it('decodes RFC 4578 PXE options with strict lengths', () => {

        const machineId = [0, ...Array.from({ length: 16 }, (_, index) => index)];
        const input = new SequentialBuffer(Buffer.from([
            93, 4, 0, 0, 0, 9,
            94, 3, 1, 2, 1,
            97, 17, ...machineId,
            255,
        ]));

        assert.deepEqual(input.getOptions(), {
            93: [0, 9],
            94: [1, 2, 1],
            97: machineId,
        });
        assert.throws(() => new SequentialBuffer(Buffer.from([93, 1, 0, 255])).getOptions(), /option 93/);
        assert.throws(() => new SequentialBuffer(Buffer.from([94, 2, 1, 2, 255])).getOptions(), /option 94/);
        assert.throws(() => new SequentialBuffer(Buffer.from([97, 2, 0, 1, 255])).getOptions(), /type 0/);
        assert.deepEqual(new SequentialBuffer(Buffer.from([97, 2, 1, 7, 255])).getOptions()[97], [1, 7]);
    });
});

describe('protocol', () => {

    const packet = {
        op: 1,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid: 42,
        secs: 0,
        flags: 0x8000,
        ciaddr: '0.0.0.0',
        yiaddr: '0.0.0.0',
        siaddr: '0.0.0.0',
        giaddr: '0.0.0.0',
        chaddr: '01-02-03-04-05-06',
        sname: '',
        file: '',
        options: {
            53: 1,
            55: [1, 3, 6],
        },
    };

    it('round-trips a complete DHCP packet', () => {

        const formatted = protocol.format(packet);
        const encoded = formatted.toBuffer();

        assert.equal(formatted._data.length, formatted._w);
        assert.equal(encoded.length < 576, true);

        assert.deepEqual(protocol.parse(encoded), {
            ...packet,
            magicCookie: protocol.DHCP_MAGIC_COOKIE,
        });
    });

    it('round-trips unknown packet options as raw bytes', () => {

        const withUnknown = {
            ...packet,
            options: {
                ...packet.options,
                128: Uint8Array.from([1, 2, 3]),
            },
        };
        const decoded = protocol.parse(protocol.format(withUnknown).toBuffer());

        assert.deepEqual(decoded.options[128], Uint8Array.from([1, 2, 3]));
    });

    it('rejects malformed packets', () => {

        assert.throws(() => protocol.parse(Buffer.alloc(239)), /too short/);

        const encoded = protocol.format(packet).toBuffer();

        encoded.writeUInt32BE(0, 236);
        assert.throws(() => protocol.parse(encoded), /magic cookie/);
    });
});

describe('IPv4 tools', () => {

    it('handles unsigned IPv4 values and subnet calculations', () => {

        assert.equal(tools.parseIp('255.255.255.255'), 0xffffffff);
        assert.equal(tools.formatIp(0xffffffff), '255.255.255.255');
        assert.equal(tools.CIDRFromNetmask('255.255.255.0'), 24);
        assert.equal(tools.formatIp(tools.netmaskFromRange('192.168.1.10', '192.168.1.200')), '255.255.255.0');
    });
});
