const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { Server } = require('../dist/cjs/server.js');
const { silentLogger } = require('../dist/cjs/logger.js');

function discover(mac, options = {}) {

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
            55: [1, 3, 6, 28, 51, 54],
            ...options,
        },
    };
}

function createMultiSubnetServer(extra = {}) {

    return new Server({
        logger: silentLogger,
        subnets: [
            {
                id: 'office',
                range: ['10.10.0.10', '10.10.0.20'],
                server: '10.10.0.1',
                netmask: '255.255.255.0',
                router: ['10.10.0.1'],
                dns: ['10.10.0.2'],
                randomIP: false,
            },
            {
                id: 'lab',
                range: ['10.20.0.10', '10.20.0.20'],
                server: '10.20.0.1',
                netmask: '255.255.255.0',
                router: ['10.20.0.1'],
                dns: ['10.20.0.2'],
                randomIP: false,
            },
        ],
        ...extra,
    });
}

describe('Server subnets', () => {

    it('selects independent pools and options by giaddr', () => {

        const server = createMultiSubnetServer();
        const sent = [];

        server._send = (host, packet) => sent.push({
            host,
            packet,
        });

        const office = discover('00:00:00:00:00:01');

        office.giaddr = '10.10.0.254';
        server.handleDiscover(office);

        const lab = discover('00:00:00:00:00:02');

        lab.giaddr = '10.20.0.254';
        server.handleDiscover(lab);
        assert.equal(sent[0].host, '10.10.0.254');
        assert.equal(sent[0].packet.yiaddr, '10.10.0.10');
        assert.deepEqual(sent[0].packet.options[3], ['10.10.0.1']);
        assert.equal(sent[1].host, '10.20.0.254');
        assert.equal(sent[1].packet.yiaddr, '10.20.0.10');
        assert.deepEqual(sent[1].packet.options[6], ['10.20.0.2']);
        assert.deepEqual(Object.keys(server._state).sort(), [
            'lab:relay:10.20.0.254:00-00-00-00-00-02',
            'office:relay:10.10.0.254:00-00-00-00-00-01',
        ]);
        assert.equal(server.leasesForSubnet('office').size, 1);
        assert.equal(server.leasesForSubnet('lab').size, 1);
        assert.throws(() => server.leasesForSubnet('missing'), /Unknown DHCP subnet/);
    });

    it('keeps REQUEST and ACK bound to the selected relay subnet', () => {

        const server = createMultiSubnetServer();
        const sent = [];

        server._send = (host, packet, callback) => {

            sent.push({
                host,
                packet,
            });
            callback?.();

            return true;
        };

        const request = discover('00:00:00:00:00:01');

        request.giaddr = '10.20.0.254';
        server.handleDiscover(request);
        request.options = {
            53: 3,
            50: '10.20.0.10',
            54: '10.20.0.1',
            55: [1, 3, 6, 51, 54],
        };
        server.handleRequest(request);

        const ack = sent.at(-1);

        assert.equal(ack.host, '10.20.0.254');
        assert.equal(ack.packet.options[53], 5);
        assert.equal(ack.packet.options[54], '10.20.0.1');
        assert.deepEqual(ack.packet.options[3], ['10.20.0.1']);
        assert.equal(server._state['lab:relay:10.20.0.254:00-00-00-00-00-01'].state, 'BOUND');
    });

    it('selects by option 118 or requested address when no relay is present', () => {

        const server = createMultiSubnetServer();
        const offers = [];

        server._send = (host, packet) => offers.push(packet.yiaddr);
        server.handleDiscover(discover('00:00:00:00:00:01', { 118: '10.20.0.5' }));
        server.handleDiscover(discover('00:00:00:00:00:02', { 50: '10.10.0.15' }));
        assert.deepEqual(offers, ['10.20.0.10', '10.10.0.15']);
    });

    it('supports explicit subnet policies and rejects ambiguous packets', () => {

        const server = new Server({
            logger: silentLogger,
            subnets: [
                {
                    id: 'pxe',
                    range: ['10.30.0.10', '10.30.0.20'],
                    randomIP: false,
                    match: (packet) => packet.vendorClassId === 'PXEClient',
                },
                {
                    id: 'other',
                    range: ['10.40.0.10', '10.40.0.20'],
                },
            ],
        });
        const errors = [];
        const offers = [];

        server.on('error', (error) => errors.push(error));
        server._send = (host, packet) => offers.push(packet.yiaddr);
        server.handleDiscover(discover('00:00:00:00:00:01', { 60: 'PXEClient' }));
        server.handleDiscover(discover('00:00:00:00:00:02'));
        assert.deepEqual(offers, ['10.30.0.11']);
        assert.match(errors.at(-1).message, /Unable to select/);
    });

    it('evaluates static factories per subnet and reserves every result', () => {

        let calls = 0;
        const server = new Server({
            logger: silentLogger,
            subnets: [
                {
                    id: 'office',
                    range: ['10.10.0.10', '10.10.0.12'],
                    server: '10.10.0.1',
                    netmask: '255.255.255.0',
                    randomIP: false,
                    static: () => {

                        calls += 1;

                        return { '00:00:00:00:00:AA': '10.10.0.10' };
                    },
                },
                {
                    id: 'lab',
                    range: ['10.20.0.10', '10.20.0.12'],
                    server: '10.20.0.1',
                    netmask: '255.255.255.0',
                    randomIP: false,
                    static: () => {

                        calls += 1;

                        return { '00:00:00:00:00:BB': '10.20.0.10' };
                    },
                },
            ],
        });
        const offers = [];

        server._send = (host, packet) => offers.push(packet.yiaddr);

        const office = discover('00:00:00:00:00:01');

        office.giaddr = '10.10.0.254';
        server.handleDiscover(office);

        const lab = discover('00:00:00:00:00:02');

        lab.giaddr = '10.20.0.254';
        server.handleDiscover(lab);
        assert.equal(calls, 2);
        assert.deepEqual(offers, ['10.10.0.11', '10.20.0.11']);
    });
});
