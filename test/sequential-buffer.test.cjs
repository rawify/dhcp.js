const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { SequentialBuffer } = require('../dist/cjs/sequential-buffer.js');

describe('SequentialBuffer legacy compatibility', () => {

    it('initializes its storage and cursors', () => {

        const defaultBuffer = new SequentialBuffer();

        assert.equal(defaultBuffer._data.length, 576);

        const buffer = new SequentialBuffer(null, 20);

        assert.equal(buffer._r, 0);
        assert.equal(buffer._w, 0);
        assert.deepEqual(buffer._data, Buffer.alloc(20));
    });

    it('writes and reads unsigned integers with exact offsets', () => {

        const buffer = new SequentialBuffer(null, 20);

        buffer.addUInt8(1);
        buffer.addUInt8(2);
        buffer.addUInt8(99);
        assert.equal(buffer._w, 3);
        assert.deepEqual(buffer._data, Buffer.from([1, 2, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        buffer._r = 0;
        assert.deepEqual([buffer.getUInt8(), buffer.getUInt8(), buffer.getUInt8()], [1, 2, 99]);
        assert.equal(buffer._r, 3);

        const uint16 = new SequentialBuffer(null, 20);

        uint16.addUInt16(1);
        uint16.addUInt16(2);
        uint16.addUInt16(99);
        assert.equal(uint16._w, 6);
        assert.deepEqual(uint16._data, Buffer.from([0, 1, 0, 2, 0, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        uint16._r = 0;
        assert.deepEqual([uint16.getUInt16(), uint16.getUInt16(), uint16.getUInt16()], [1, 2, 99]);
        assert.equal(uint16._r, 6);

        const uint32 = new SequentialBuffer(null, 20);

        uint32.addUInt32(1);
        uint32.addUInt32(2);
        uint32.addUInt32(99);
        assert.equal(uint32._w, 12);
        assert.deepEqual(uint32._data, Buffer.from([0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 99, 0, 0, 0, 0, 0, 0, 0, 0]));
        uint32._r = 0;
        assert.deepEqual([uint32.getUInt32(), uint32.getUInt32(), uint32.getUInt32()], [1, 2, 99]);
        assert.equal(uint32._r, 12);
    });

    it('writes and reads ASCII, UTF-8, and fixed-length strings', () => {

        const ascii = new SequentialBuffer(null, 20);

        ascii.addASCII('');
        ascii.addASCII('abc');
        assert.equal(ascii._w, 3);
        assert.deepEqual(ascii._data, Buffer.from([97, 98, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        ascii._r = 0;
        assert.equal(ascii.getASCII(3), 'abc');

        const utf8 = new SequentialBuffer(null, 20);

        utf8.addUTF8('i❤u');
        assert.equal(utf8._w, 5);
        assert.deepEqual(utf8._data, Buffer.from([0x69, 0xe2, 0x9d, 0xa4, 0x75, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        utf8._r = 0;
        assert.equal(utf8.getUTF8(5), 'i❤u');

        const fixed = new SequentialBuffer(Buffer.from('abcdefghij'));

        fixed.addASCII('pqs', 8);
        assert.deepEqual(fixed._data, Buffer.from([0x70, 0x71, 0x73, 0, 0, 0, 0, 0, 0x69, 0x6a]));
        fixed._w = 0;
        fixed.addUTF8('pqs', 8);
        assert.deepEqual(fixed._data, Buffer.from([0x70, 0x71, 0x73, 0, 0, 0, 0, 0, 0x69, 0x6a]));
    });

    it('writes and reads IP lists and padded MAC addresses', () => {

        const ips = new SequentialBuffer(null, 20);

        ips.addIPs(['1.2.3.4', '8.8.8.8', '192.255.238.238']);
        assert.equal(ips._w, 12);
        assert.deepEqual(ips._data, Buffer.from([1, 2, 3, 4, 8, 8, 8, 8, 192, 255, 238, 238, 0, 0, 0, 0, 0, 0, 0, 0]));
        ips._r = 0;
        assert.deepEqual(ips.getIPs(12), ['1.2.3.4', '8.8.8.8', '192.255.238.238']);

        const mac = new SequentialBuffer(null, 20);

        mac.addUInt16(4);
        mac.addMac('1-2-3-4-5-6');
        assert.equal(mac._w, 18);
        assert.deepEqual(mac._data, Buffer.from([0, 4, 1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        mac._r = 2;
        assert.equal(mac.getMAC(1, 6), '01-02-03-04-05-06');
        assert.equal(mac._r, 18);
    });

    it('encodes the legacy mixed option byte layouts exactly', () => {

        const first = new SequentialBuffer(null, 30);

        first.addOptions({
            1: '1.2.3.4',
            2: 99,
            3: '192.168.0.1',
            4: ['192.168.2.2', '66.55.44.33'],
        });
        assert.deepEqual(first._data, Buffer.from([
            1, 4, 1, 2, 3, 4, 2, 4, 0, 0, 0, 99, 3, 4, 192, 168, 0, 1,
            4, 8, 192, 168, 2, 2, 66, 55, 44, 33, 0, 0,
        ]));

        const second = new SequentialBuffer(null, 21);

        second.addOptions({
            145: [1, 2, 3],
            80: false,
            56: 'whoo',
            57: 96,
            12: '',
            54: '192.168.2.2',
        });
        assert.deepEqual(second._data, Buffer.from([
            54, 4, 192, 168, 2, 2, 56, 4, 119, 104, 111, 111, 57, 2, 0, 96, 145, 3, 1, 2, 3,
        ]));
    });

    it('decodes mixed and UInt16 list options with exact cursors', () => {

        const mixed = new SequentialBuffer(Buffer.from([
            1, 4, 1, 2, 3, 4, 2, 4, 0, 0, 0, 99, 3, 4, 192, 168, 0, 1,
            4, 8, 192, 168, 2, 2, 66, 55, 44, 33, 255, 0,
        ]));

        assert.deepEqual(mixed.getOptions(), {
            1: '1.2.3.4',
            2: 99,
            3: ['192.168.0.1'],
            4: ['192.168.2.2', '66.55.44.33'],
        });
        assert.equal(mixed._r, 29);

        const uint16s = new SequentialBuffer(null, 10);

        uint16s.addOptions({ 25: [1, 2, 3] });
        assert.deepEqual(uint16s._data, Buffer.from([25, 6, 0, 1, 0, 2, 0, 3, 0, 0]));
        uint16s._r = 0;
        assert.deepEqual(uint16s.getOptions(), { 25: [1, 2, 3] });
        assert.equal(uint16s._r, 10);
    });

    it('leaves storage unchanged for empty options and reads hex slices', () => {

        const empty = new SequentialBuffer(Buffer.alloc(20, 32));

        empty.addOptions({});
        assert.deepEqual(empty._data, Buffer.alloc(20, 32));

        const hex = new SequentialBuffer(Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9]));

        assert.deepEqual([hex.getInt8(), hex.getInt8(), hex.getInt8()], [1, 2, 3]);
        assert.equal(hex.getHex(5), '0405060708');
        assert.equal(hex.getInt8(), 9);
    });
});
