const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
    Client, DHCPFORCERENEW, Server, decodeVendorOptions, encodeVendorOptions, silentLogger,
} = require('../dist/cjs/index.js');

function packet(type) {

    return {
        op: 2,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid: 1,
        secs: 0,
        flags: 0,
        ciaddr: '0.0.0.0',
        yiaddr: '10.0.0.10',
        siaddr: '10.0.0.1',
        giaddr: '0.0.0.0',
        chaddr: '00-00-00-00-00-01',
        sname: '',
        file: '',
        options: {
            53: type,
            54: '10.0.0.1',
        },
    };
}

describe('archive-inspired extensions', () => {

    it('round-trips vendor-specific TLV suboptions', () => {

        const encoded = encodeVendorOptions({
            1: [0x41, 0x42],
            7: Uint8Array.from([1, 2, 3]),
        });

        assert.deepEqual(encoded, [1, 2, 0x41, 0x42, 7, 3, 1, 2, 3]);
        assert.deepEqual(decodeVendorOptions(encoded), {
            1: Uint8Array.from([0x41, 0x42]),
            7: Uint8Array.from([1, 2, 3]),
        });
        assert.throws(() => decodeVendorOptions([1, 3, 1]), /Truncated/);
    });

    it('sends DHCPFORCERENEW only to a bound client', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
        });
        const sent = [];

        server._send = (host, outgoing) => sent.push({
            host,
            outgoing,
        });
        assert.equal(server.sendForceRenew('00:00:00:00:00:01'), false);
        server.handleDiscover({
            ...packet(1),
            op: 1,
        });
        server.handleRequest({
            ...packet(3),
            op: 1,
            options: {
                53: 3,
                50: '10.0.0.10',
                54: '10.0.0.1',
            },
        });
        assert.equal(server.sendForceRenew('00:00:00:00:00:01'), true);
        assert.equal(sent.at(-1).host, '10.0.0.10');
        assert.equal(sent.at(-1).outgoing.options[53], DHCPFORCERENEW);
    });

    it('renews a bound client after DHCPFORCERENEW', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            autoRenew: false,
            forceRenewDelay: 0,
            logger: silentLogger,
        });
        const sent = [];

        client._send = (host, outgoing) => sent.push({
            host,
            outgoing,
        });
        client.sendDiscover();
        client.handleOffer(packet(2));
        client.handleAck(packet(5));
        sent.length = 0;
        client.handleForceRenew(packet(DHCPFORCERENEW));
        assert.equal(client.state.state, 'RENEWING');
        assert.equal(sent[0].host, '10.0.0.1');
        assert.equal(sent[0].outgoing.options[53], 3);
    });
});
