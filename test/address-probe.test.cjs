const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { interpretNeighborOutput } = require('../dist/cjs/address-probe.js');
const { silentLogger } = require('../dist/cjs/logger.js');
const { Server } = require('../dist/cjs/server.js');

function discover(mac) {

    return {
        op: 1,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid: 1,
        secs: 0,
        flags: 0,
        ciaddr: '0.0.0.0',
        yiaddr: '0.0.0.0',
        siaddr: '0.0.0.0',
        giaddr: '0.0.0.0',
        chaddr: mac,
        sname: '',
        file: '',
        options: {
            53: 1,
            55: [1, 3, 6, 51, 54],
        },
    };
}

describe('Address probing', () => {

    it('quarantines a conflicting dynamic address and offers the next candidate', () => {

        const calls = [];
        const statuses = new Map([
            ['10.0.0.10', 'in-use'],
            ['10.0.0.11', 'available'],
            ['10.0.0.12', 'available'],
        ]);
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
            addressProbe: {
                probe(address) {

                    calls.push(address);

                    return statuses.get(address);
                },
            },
        });
        const conflicts = [];
        const offers = [];

        server.on('addressConflict', (address) => conflicts.push(address));
        server._send = (host, packet) => offers.push(packet.yiaddr);
        server.handleDiscover(discover('00:00:00:00:00:01'));
        server.handleDiscover(discover('00:00:00:00:00:02'));

        assert.deepEqual(calls, ['10.0.0.10', '10.0.0.11', '10.0.0.12']);
        assert.deepEqual(conflicts, ['10.0.0.10']);
        assert.deepEqual(offers, ['10.0.0.11', '10.0.0.12']);
    });

    it('does not replace a conflicting static assignment with a dynamic address', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            logger: silentLogger,
            static: {
                '00:00:00:00:00:AA': '10.0.0.50',
            },
            addressProbe: {
                probe: () => 'in-use',
            },
        });
        const offers = [];

        server._send = (host, packet) => offers.push(packet.yiaddr);
        server.handleDiscover(discover('00:00:00:00:00:AA'));

        assert.deepEqual(offers, []);
        assert.equal(server.leases.get('00-00-00-00-00-AA').state, 'DECLINED');
        assert.equal(server.leases.get('00-00-00-00-00-AA').address, '10.0.0.50');
    });

    it('skips local probing for relay subnets', () => {

        let calls = 0;
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            netmask: '255.255.255.0',
            logger: silentLogger,
            addressProbe: {
                probe() {

                    calls += 1;

                    return 'in-use';
                },
            },
        });
        const request = discover('00:00:00:00:00:01');
        const offers = [];

        request.giaddr = '10.0.0.254';
        server._send = (host, packet) => offers.push(packet.yiaddr);
        server.handleDiscover(request);

        assert.equal(calls, 0);
        assert.equal(offers.length, 1);
    });

    it('offers on an inconclusive result and supports asynchronous probes', async () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
            addressProbe: {
                probe: async () => 'unknown',
            },
        });
        const inconclusive = [];
        const offers = [];

        server.on('addressProbeInconclusive', (address) => inconclusive.push(address));
        server._send = (host, packet) => offers.push(packet.yiaddr);
        server.handleDiscover(discover('00:00:00:00:00:01'));
        await new Promise((resolve) => setImmediate(resolve));

        assert.deepEqual(inconclusive, ['10.0.0.10']);
        assert.deepEqual(offers, ['10.0.0.10']);
    });

    it('interprets common platform neighbor-cache output', () => {

        assert.equal(interpretNeighborOutput('darwin', '? (10.0.0.10) at aa:bb:cc:dd:ee:ff on en0'), 'in-use');
        assert.equal(interpretNeighborOutput('darwin', '10.0.0.10 (10.0.0.10) -- no entry'), 'available');
        assert.equal(interpretNeighborOutput('linux', '10.0.0.10 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE'), 'in-use');
        assert.equal(interpretNeighborOutput('linux', '10.0.0.10 dev eth0 FAILED'), 'available');
        assert.equal(interpretNeighborOutput('win32', '10.0.0.10  aa-bb-cc-dd-ee-ff  dynamic'), 'in-use');
        assert.equal(interpretNeighborOutput('win32', ''), 'unknown');
    });
});
