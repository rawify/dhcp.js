const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { Client } = require('../dist/cjs/client.js');
const { silentLogger } = require('../dist/cjs/logger.js');

function response(type, extra = {}) {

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
            ...extra,
        },
    };
}

describe('Client', () => {

    it('uses standard features when features is omitted or empty', () => {

        const expected = [1, 3, 51, 54, 6];

        assert.deepEqual(new Client({ logger: silentLogger }).config('features'), expected);
        assert.deepEqual(new Client({
            features: [],
            logger: silentLogger,
        }).config('features'), expected);
        assert.equal(expected.includes(0), false);
    });

    it('performs discover, offer, request and ack state transitions', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            autoRenew: false,
            logger: silentLogger,
        });
        const sent = [];

        client._send = (host, packet) => sent.push({
            host,
            packet,
        });
        client.sendDiscover();
        assert.equal(client.state.state, 'SELECTING');
        assert.equal(sent[0].packet.options[53], 1);
        assert.equal(sent[0].packet.options[57], 576);
        client.handleOffer(response(2, { 54: '10.0.0.1' }));
        assert.equal(client.state.state, 'REQUESTING');
        assert.equal(sent[1].packet.options[50], '10.0.0.10');
        assert.equal(sent[1].packet.options[54], '10.0.0.1');
        client.handleAck(response(5, {
            1: '255.255.255.0',
            3: ['10.0.0.1'],
            6: ['1.1.1.1'],
            51: 120,
            54: '10.0.0.1',
        }));
        assert.equal(client.state.state, 'BOUND');
        assert.equal(client.state.renewPeriod, 60);
        assert.equal(client.state.rebindPeriod, 105);
        assert.deepEqual(client.state.options.dns, ['1.1.1.1']);
    });

    it('advertises a configured receive size no smaller than the RFC baseline', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            maxMessageSize: 1472,
            logger: silentLogger,
        });
        let request;

        client._send = (host, packet) => {

            request = packet;
        };
        client.sendDiscover();

        assert.equal(request.options[57], 1472);
        assert.throws(() => new Client({
            maxMessageSize: 575,
            logger: silentLogger,
        }).sendDiscover(), /between 576 and 65507/);
    });

    it('sends configured vendor and client identifiers without requesting them', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            clientId: 'asset-123',
            vendorClassId: 'PXEClient',
            autoRenew: false,
            logger: silentLogger,
        });
        let discover;

        client._send = (host, packet) => {

            discover = packet;
        };
        client.sendDiscover();
        assert.equal(discover.options[60], 'PXEClient');
        assert.equal(discover.options[61], 'asset-123');
        assert.equal(discover.options[55].includes(60), false);
        assert.equal(discover.options[55].includes(61), false);
    });

    it('ignores responses with a mismatched echoed client identifier', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            clientId: 'asset-123',
            autoRenew: false,
            logger: silentLogger,
        });
        const sent = [];

        client._send = (host, packet) => sent.push(packet);
        client.sendDiscover();
        client.handleOffer(response(2, {
            54: '10.0.0.1',
            61: 'another-client',
        }));
        assert.equal(client.state.state, 'SELECTING');
        assert.equal(sent.length, 1);
        client.handleOffer(response(2, {
            54: '10.0.0.1',
            61: 'asset-123',
        }));
        assert.equal(client.state.state, 'REQUESTING');
    });

    it('requests and maps instance-local custom options', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            features: ['pxelinuxConfig'],
            autoRenew: false,
            logger: silentLogger,
            optionDefinitions: {
                209: {
                    name: 'PXELINUX Config File',
                    type: 'ASCII',
                    config: 'pxelinuxConfig',
                },
            },
        });
        let discover;

        client._send = (host, packet) => {

            discover = packet;
        };
        client.sendDiscover();
        assert.equal(discover.options[55].includes(209), true);
        client.handleAck(response(5, {
            51: 120,
            54: '10.0.0.1',
            209: 'menu.c32',
        }));
        assert.equal(client.state.options.pxelinuxConfig, 'menu.c32');
    });

    it('uses RFC-correct ciaddr and option sets for renew and rebind', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            autoRenew: false,
            logger: silentLogger,
        });
        const sent = [];

        client._send = (host, packet) => sent.push({
            host,
            packet,
        });
        client.sendDiscover();
        client.handleOffer(response(2, { 54: '10.0.0.1' }));
        client.handleAck(response(5, {
            51: 120,
            54: '10.0.0.1',
        }));
        sent.length = 0;
        client.sendRenew();
        assert.equal(sent[0].host, '10.0.0.1');
        assert.equal(sent[0].packet.ciaddr, '10.0.0.10');
        assert.equal(sent[0].packet.options[50], undefined);
        assert.equal(sent[0].packet.options[54], undefined);
        client.sendRebind();
        assert.equal(sent[1].host, '255.255.255.255');
        assert.equal(sent[1].packet.ciaddr, '10.0.0.10');
    });

    it('emits addressChanged only when a bound address changes', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            autoRenew: false,
            logger: silentLogger,
        });
        const changes = [];

        client._send = () => {};
        client.on('addressChanged', (previousAddress, currentAddress, lease) => {

            changes.push({
                previousAddress,
                currentAddress,
                leaseAddress: lease.address,
            });
        });
        client.sendDiscover();
        client.handleOffer(response(2, { 54: '10.0.0.1' }));
        client.handleAck(response(5, {
            51: 120,
            54: '10.0.0.1',
        }));
        assert.deepEqual(changes, []);
        client.sendRenew();
        client.handleAck({
            ...response(5, {
                51: 120,
                54: '10.0.0.1',
            }),
            yiaddr: '10.0.0.11',
        });
        assert.deepEqual(changes, [{
            previousAddress: '10.0.0.10',
            currentAddress: '10.0.0.11',
            leaseAddress: '10.0.0.11',
        }]);
    });

    it('releases to the selected server and clears its binding', () => {

        const client = new Client({
            mac: '00:00:00:00:00:01',
            autoRenew: false,
            logger: silentLogger,
        });
        const sent = [];

        client._send = (host, packet) => sent.push({
            host,
            packet,
        });
        client.sendDiscover();
        client.handleOffer(response(2, { 54: '10.0.0.1' }));
        client.handleAck(response(5, { 54: '10.0.0.1' }));
        sent.length = 0;
        client.sendRelease();
        assert.equal(sent[0].host, '10.0.0.1');
        assert.equal(sent[0].packet.ciaddr, '10.0.0.10');
        assert.equal(client.state.state, 'RELEASED');
    });
});
