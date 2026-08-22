const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { formatServerState } = require('../dist/cjs/cli-output.js');

function packet(options = {}) {

    return {
        op: 2,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid: 1,
        secs: 0,
        flags: 0,
        ciaddr: '0.0.0.0',
        yiaddr: '192.168.0.66',
        siaddr: '192.168.0.1',
        giaddr: '0.0.0.0',
        chaddr: '12-34-56-78-90-98',
        sname: '',
        file: '',
        options,
    };
}

describe('CLI output', () => {

    it('formats received requests concisely', () => {

        assert.deepEqual(formatServerState('DISCOVER', packet({ 53: 1 })), [
            'Received DHCPDISCOVER from 12-34-56-78-90-98',
        ]);
        assert.deepEqual(formatServerState('REQUEST', packet({ 53: 3 })), [
            'Received DHCPREQUEST from 12-34-56-78-90-98',
        ]);
    });

    it('formats offers with network configuration', () => {

        assert.deepEqual(formatServerState('OFFER', packet({
            1: '255.255.255.128',
            3: ['192.168.0.1'],
            53: 2,
        })), [
            'Send DHCPOFFER to 12-34-56-78-90-98',
            '    - address: 192.168.0.66',
            '    - netmask: 255.255.255.128',
            '    - router: 192.168.0.1',
        ]);
    });

    it('formats acknowledgements and active lease count', () => {

        assert.deepEqual(formatServerState('ACK', packet({
            1: '255.255.255.128',
            3: ['192.168.0.1'],
            53: 5,
        }), 17), [
            'Send DHCPACK to 12-34-56-78-90-98',
            '    - address: 192.168.0.66',
            '    - netmask: 255.255.255.128',
            '    - router: 192.168.0.1',
            'Active Leases: 17',
        ]);
    });
});
