const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { describe, it } = require('node:test');
const { Server } = require('../dist/cjs/server.js');
const { silentLogger } = require('../dist/cjs/logger.js');
const protocol = require('../dist/cjs/protocol.js');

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

class FakeSocket extends EventEmitter {

    constructor() {

        super();
        this.running = false;
        this.operations = [];
        this.buffers = [];
    }

    address() {

        return {
            address: '0.0.0.0',
            family: 'IPv4',
            port: 1067,
        };
    }

    setBroadcast() {}

    bind(port, host, callback) {

        this.running = true;
        this.boundPort = port;
        this.boundHost = host;
        this.emit('listening');
        callback();
    }

    send(buffer, port, host, callback) {

        if (!this.running) {
            throw Object.assign(new Error('Not running'), { code: 'ERR_SOCKET_DGRAM_NOT_RUNNING' });
        }
        this.operations.push('send');
        this.buffers.push(buffer);
        callback(null, buffer.length);
    }

    close(callback) {

        if (!this.running) {
            throw Object.assign(new Error('Not running'), { code: 'ERR_SOCKET_DGRAM_NOT_RUNNING' });
        }
        this.operations.push('close');
        this.running = false;
        callback?.();
        this.emit('close');
    }
}

describe('Server', () => {

    it('offers and binds an address through the legacy methods', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
        });
        const sent = [];

        server._send = (host, packet) => sent.push({
            host,
            packet,
        });

        const request = discover('00:00:00:00:00:01');

        server.handleDiscover(request);
        assert.equal(sent[0].packet.yiaddr, '10.0.0.10');
        request.options = {
            53: 3,
            50: '10.0.0.10',
            54: '10.0.0.1',
        };
        server.handleRequest(request);
        assert.equal(sent[1].packet.options[53], 5);
        assert.equal(server._state['00-00-00-00-00-01'].state, 'BOUND');
        assert.ok(server._state['00-00-00-00-00-01'].bindTime instanceof Date);
    });

    it('can close safely from bound after the ACK was sent', async () => {

        const socket = new FakeSocket();
        const server = new Server(
            {
                range: ['10.0.0.10', '10.0.0.10'],
                server: '10.0.0.1',
                randomIP: false,
                logger: silentLogger,
            },
            false,
            socket,
        );
        let closeCallbacks = 0;

        server.on('bound', () => {

            server.close(() => {

                closeCallbacks += 1;
            });
            server.close(() => {

                closeCallbacks += 1;
            });
        });
        server.listen(1067);
        server.handleDiscover(discover('00:00:00:00:00:01'));
        socket.operations.length = 0;

        const request = discover('00:00:00:00:00:01');

        request.options = {
            53: 3,
            50: '10.0.0.10',
            54: '10.0.0.1',
        };
        assert.doesNotThrow(() => server.handleRequest(request));
        await new Promise((resolve) => setImmediate(resolve));
        assert.deepEqual(socket.operations, ['send', 'close']);
        assert.equal(closeCallbacks, 2);
        assert.doesNotThrow(() => server.close());
    });

    it('binds wildcard for broadcasts and supports strict host binding explicitly', () => {

        const broadcastSocket = new FakeSocket();
        const watcher = new Server({
            range: ['0.0.0.0', '0.0.0.0'],
            logger: silentLogger,
        }, true, broadcastSocket);

        watcher.listen(null, '192.0.2.10');
        assert.equal(broadcastSocket.boundHost, '0.0.0.0');
        watcher.close();

        const strictSocket = new FakeSocket();
        const strict = new Server({
            range: ['0.0.0.0', '0.0.0.0'],
            logger: silentLogger,
        }, true, strictSocket);

        strict.listen({
            port: 1067,
            host: '192.0.2.10',
            receiveBroadcast: false,
        });
        assert.equal(strictSocket.boundHost, '192.0.2.10');
        strict.close();
    });

    it('emits state as an alias of stage', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
        });
        const stages = [];
        const states = [];

        server._send = () => {};
        server.on('stage', (state, packet) => stages.push([state, packet]));
        server.on('state', (state, packet) => states.push([state, packet]));
        server.handleDiscover(discover('00:00:00:00:00:01'));
        assert.deepEqual(states, stages);
        assert.deepEqual(states.map(([state]) => state), ['DISCOVER', 'OFFER']);
    });

    it('does not throw or send an undefined address when the pool is full', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            randomIP: true,
            logger: silentLogger,
        });
        const sent = [];
        let exhausted = 0;

        server._send = (host, packet) => sent.push({
            host,
            packet,
        });
        server.on('poolExhausted', () => exhausted += 1);
        server.handleDiscover(discover('00:00:00:00:00:01'));
        assert.doesNotThrow(() => server.handleDiscover(discover('00:00:00:00:00:02')));
        assert.equal(exhausted, 1);
        assert.equal(sent.length, 1);
        assert.equal(sent[0].packet.yiaddr, '10.0.0.10');
    });

    it('sends a NAK instead of an invalid ACK when a request exhausts the pool', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
        });
        const sent = [];

        server._send = (host, packet) => sent.push({
            host,
            packet,
        });

        const first = discover('00:00:00:00:00:01');

        server.handleDiscover(first);
        first.options = {
            53: 3,
            50: '10.0.0.10',
            54: '10.0.0.1',
        };
        server.handleRequest(first);

        const second = discover('00:00:00:00:00:02');

        second.options = {
            53: 3,
            50: '10.0.0.10',
            54: '10.0.0.1',
        };
        assert.doesNotThrow(() => server.handleRequest(second));
        assert.equal(sent.at(-1).packet.options[53], 6);
        assert.equal(sent.at(-1).packet.yiaddr, '0.0.0.0');
    });

    it('passes decoded option attributes to configuration callbacks', () => {

        let identity;
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
            hostname(packet) {

                identity = [packet.clientId, packet.vendorClassId];

                return 'device';
            },
            forceOptions: ['hostname'],
        });
        let response;

        server._send = (host, packet) => {

            response = packet;
        };

        const request = discover('00:00:00:00:00:01');

        request.options[61] = 'client-1';
        request.options[60] = 'PXEClient';
        server.handleDiscover(request);
        assert.deepEqual(identity, ['client-1', 'PXEClient']);
        assert.equal(response.options[12], 'device');
    });

    it('serves typed custom options from an instance-local registry', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
            optionDefinitions: {
                209: {
                    name: 'PXELINUX Config File',
                    type: 'ASCII',
                    config: 'pxelinuxConfig',
                },
            },
            pxelinuxConfig: 'menu.c32',
            forceOptions: ['pxelinuxConfig'],
        });
        let response;

        server._send = (host, packet) => {

            response = packet;
        };
        server.handleDiscover(discover('00:00:00:00:00:01'));
        assert.equal(response.options[209], 'menu.c32');
    });

    it('uses 576 bytes without option 57 and caps negotiated response sizes', () => {

        const optionDefinitions = {
            224: {
                name: 'Large option A',
                type: 'UInt8s',
                config: 'largeOptionA',
            },
            225: {
                name: 'Large option B',
                type: 'UInt8s',
                config: 'largeOptionB',
            },
        };
        const common = {
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
            optionDefinitions,
            largeOptionA: Array(180).fill(1),
            largeOptionB: Array(180).fill(2),
            forceOptions: ['largeOptionA', 'largeOptionB'],
        };
        const socket = new FakeSocket();
        const server = new Server({
            ...common,
            maxMessageSize: 900,
        }, false, socket);

        server.listen(1067);
        server.handleDiscover(discover('00:00:00:00:00:01'));
        assert.equal(socket.buffers.length, 0);

        const negotiated = discover('00:00:00:00:00:02');

        negotiated.options[57] = 900;
        server.handleDiscover(negotiated);
        assert.equal(socket.buffers.length, 1);
        assert.equal(socket.buffers[0].length > 576, true);
        assert.equal(socket.buffers[0].length <= 900, true);

        const cappedSocket = new FakeSocket();
        const capped = new Server({
            ...common,
            maxMessageSize: 600,
        }, false, cappedSocket);

        capped.listen(1068);
        capped.handleDiscover(negotiated);
        assert.equal(cappedSocket.buffers.length, 0);
        server.close();
        capped.close();
    });

    it('adds ACK-only options from config or an explicit sendAck call', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
            optionDefinitions: {
                252: {
                    name: 'WPAD URL',
                    type: 'ASCII',
                },
            },
            ackOptions: (request) => ({ 252: `http://wpad/${request.chaddr}` }),
        });
        const sent = [];

        server._send = (host, packet) => sent.push(packet);

        const request = discover('00:00:00:00:00:01');

        server.handleDiscover(request);
        request.options = {
            53: 3,
            50: '10.0.0.10',
            54: '10.0.0.1',
        };
        server.handleRequest(request);
        assert.equal(sent.at(-1).options[252], 'http://wpad/00:00:00:00:00:01');
        server.sendAck(request, {
            address: '10.0.0.10',
            options: {
                252: 'http://override/wpad.dat',
                53: 1,
            },
        });
        assert.equal(sent.at(-1).options[252], 'http://override/wpad.dat');
        assert.equal(sent.at(-1).options[53], 5);
    });

    it('uses option 61 instead of chaddr as the lease identity', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.11'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
        });
        const offers = [];

        server._send = (host, packet) => offers.push(packet.yiaddr);

        const first = discover('00:00:00:00:00:01');

        first.options[61] = 'asset-123';
        server.handleDiscover(first);
        assert.equal(server._state['client-id:YXNzZXQtMTIz'].address, '10.0.0.10');

        const moved = discover('00:00:00:00:00:02');

        moved.options[61] = 'asset-123';
        server.handleDiscover(moved);
        assert.deepEqual(offers, ['10.0.0.10', '10.0.0.10']);
        assert.equal(server.leases.size, 1);
    });

    it('passes the request to static resolvers and reserves their bindings', () => {

        const seen = [];
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
            static(request) {

                seen.push(request);

                return { '00:00:00:00:00:AA': '10.0.0.10' };
            },
            staticReservations: { '00:00:00:00:00:AA': '10.0.0.10' },
        });
        const offers = [];

        server._send = (host, packet) => offers.push(packet.yiaddr);

        const dynamic = discover('00:00:00:00:00:01');
        const reserved = discover('00:00:00:00:00:AA');

        server.handleDiscover(dynamic);
        server.handleDiscover(reserved);
        assert.deepEqual(offers, ['10.0.0.11', '10.0.0.10']);
        assert.equal(seen[0], dynamic);
        assert.equal(seen[1], reserved);
    });

    it('keeps static-only servers silent for unknown clients', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
            allocationPolicy: 'static-only',
            static: { '00:00:00:00:00:AA': '10.0.0.10' },
        });
        const sent = [];
        const ignored = [];

        server._send = (host, packet) => sent.push(packet);
        server.on('clientIgnored', (packet, subnetId, reason) => ignored.push({
            packet,
            subnetId,
            reason,
        }));

        const unknown = discover('00:00:00:00:00:01');

        server.handleDiscover(unknown);
        unknown.options = {
            53: 3,
            50: '10.0.0.11',
            54: '10.0.0.1',
        };
        server.handleRequest(unknown);
        server.handleDiscover(discover('00:00:00:00:00:AA'));

        assert.equal(sent.length, 1);
        assert.equal(sent[0].yiaddr, '10.0.0.10');
        assert.equal(ignored.length, 2);
        assert.deepEqual(ignored.map(({ subnetId, reason }) => [subnetId, reason]), [
            ['default', 'static-only'],
            ['default', 'static-only'],
        ]);
        assert.deepEqual(Object.keys(server._state), ['00-00-00-00-00-AA']);
    });

    it('uses byte-exact Relay Agent bindings with static-only policy', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
            allocationPolicy: 'static-only',
            relayBindings: [{
                address: '10.0.0.10',
                giaddr: '10.0.0.254',
                circuitId: { hex: '0102' },
                remoteId: { base64: 'qrs=' },
            }],
        });
        const sent = [];
        const known = discover('00:00:00:00:00:01');

        server._send = (host, packet) => sent.push({
            host,
            packet,
        });
        known.giaddr = '10.0.0.254';
        known.options[82] = [2, 2, 0xaa, 0xbb, 1, 2, 1, 2];
        server.handleDiscover(known);

        const unknown = discover('00:00:00:00:00:02');

        unknown.giaddr = '10.0.0.254';
        unknown.options[82] = [1, 2, 1, 3, 2, 2, 0xaa, 0xbb];
        server.handleDiscover(unknown);

        assert.equal(sent.length, 1);
        assert.equal(sent[0].host, '10.0.0.254');
        assert.equal(sent[0].packet.yiaddr, '10.0.0.10');
        assert.equal(server.leases.size, 1);
    });

    it('reserves callback Relay Agent bindings from dynamic allocation', () => {

        const contexts = [];
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
            relayReservations: ['10.0.0.10'],
            relayBindings(context) {

                contexts.push(context);

                return context.circuitId?.[0] === 7 ? '10.0.0.10' : undefined;
            },
        });
        const offers = [];
        const relayed = discover('00:00:00:00:00:01');

        server._send = (host, packet) => offers.push(packet.yiaddr);
        relayed.giaddr = '10.0.0.254';
        relayed.options[82] = [1, 1, 7];
        server.handleDiscover(discover('00:00:00:00:00:02'));
        server.handleDiscover(relayed);

        assert.deepEqual(offers, ['10.0.0.11', '10.0.0.10']);
        assert.equal(contexts[1].subnetId, 'default');
        assert.deepEqual(contexts[1].circuitId, Uint8Array.from([7]));
    });

    it('continues serving external static leases after the dynamic pool is full', () => {

        const staticBindings = {
            '00:00:00:00:00:AA': '10.0.0.50',
            '00:00:00:00:00:BB': '10.0.0.51',
        };
        const server = new Server({
            range: ['10.0.0.29', '10.0.0.30'],
            server: '10.0.0.25',
            netmask: '255.255.255.192',
            randomIP: false,
            logger: silentLogger,
            staticReservations: staticBindings,
            static: () => staticBindings,
        });
        const offers = [];
        let exhausted = 0;

        server._send = (host, packet) => offers.push(packet.yiaddr);
        server.on('poolExhausted', () => {

            exhausted += 1;
        });
        server.handleDiscover(discover('00:00:00:00:00:01'));
        server.handleDiscover(discover('00:00:00:00:00:02'));
        server.handleDiscover(discover('00:00:00:00:00:03'));
        assert.doesNotThrow(() => server.handleDiscover(discover('00:00:00:00:00:AA')));
        assert.doesNotThrow(() => server.handleDiscover(discover('00:00:00:00:00:BB')));
        assert.equal(exhausted, 1);
        assert.deepEqual(offers, ['10.0.0.29', '10.0.0.30', '10.0.0.50', '10.0.0.51']);
    });

    it('continues receiving socket messages after pool exhaustion', () => {

        const socket = new FakeSocket();
        const server = new Server({
            range: ['10.0.0.29', '10.0.0.29'],
            server: '10.0.0.25',
            netmask: '255.255.255.192',
            randomIP: false,
            logger: silentLogger,
            staticReservations: { '00:00:00:00:00:AA': '10.0.0.50' },
            static: () => ({ '00:00:00:00:00:AA': '10.0.0.50' }),
        }, false, socket);
        let messages = 0;
        let exhausted = 0;

        server.on('message', () => {

            messages += 1;
        });
        server.on('poolExhausted', () => {

            exhausted += 1;
        });
        server.listen(1067);

        const emitDiscover = (mac) => socket.emit(
            'message',
            protocol.format(discover(mac)).toBuffer(),
            {
                address: '0.0.0.0',
                family: 'IPv4',
                port: 68,
                size: 0,
            },
        );

        emitDiscover('00:00:00:00:00:01');
        emitDiscover('00:00:00:00:00:02');
        emitDiscover('00:00:00:00:00:AA');
        assert.equal(messages, 3);
        assert.equal(exhausted, 1);
        assert.equal(socket.operations.filter((operation) => operation === 'send').length, 2);
        server.close();
    });

    it('handles Windows PXE options and unknown requested options without errors', () => {

        let pxe;
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.20'],
            server: '10.0.0.1',
            logger: silentLogger,
            bootFile(packet) {

                pxe = [packet.clientSystemArchitecture, packet.clientNetworkInterface, packet.clientMachineIdentifier];

                return 'bootx64.efi';
            },
            forceOptions: ['bootFile'],
        });
        const errors = [];
        let response;

        server.on('error', (error) => errors.push(error));
        server._send = (host, packet) => {

            response = packet;
        };

        const request = discover('44:1E:A1:C5:1A:E5');

        request.options = {
            53: 1,
            55: [1, 2, 3, 6, 93, 94, 97, 128, 129, 130, 131, 132, 133, 134, 135],
            57: 1260,
            60: 'PXEClient:Arch:00009:UNDI:002001',
            93: [9],
            94: [1, 2, 1],
            97: [0, ...Array.from({ length: 16 }, (_, index) => index)],
        };
        assert.doesNotThrow(() => server.handleDiscover(request));
        assert.deepEqual(errors, []);
        assert.deepEqual(pxe[0], [9]);
        assert.deepEqual(pxe[1], [1, 2, 1]);
        assert.equal(pxe[2].length, 17);
        assert.equal(response.options[67], 'bootx64.efi');
    });

    it('keeps option 28 separate from the limited broadcast transport destination', () => {

        const server = new Server({
            range: ['192.168.1.10', '192.168.1.10'],
            server: '192.168.1.1',
            broadcast: '192.168.1.255',
            forceOptions: ['broadcast'],
            logger: silentLogger,
        });
        let sent;

        server._send = (host, packet) => {

            sent = {
                host,
                packet,
            };
        };
        server.handleDiscover(discover('00:00:00:00:00:01'));
        assert.equal(sent.host, '255.255.255.255');
        assert.equal(sent.packet.options[28], '192.168.1.255');
    });

    it('unicasts renew and INFORM acknowledgements to ciaddr', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
        });
        const sent = [];

        server._send = (host, packet) => sent.push({
            host,
            packet,
        });

        const renewal = discover('00:00:00:00:00:01');

        renewal.options = { 53: 3 };
        renewal.ciaddr = '10.0.0.10';
        server.handleRequest(renewal);
        assert.equal(sent.at(-1).host, '10.0.0.10');

        const inform = discover('00:00:00:00:00:02');

        inform.options = {
            53: 8,
            55: [1, 3, 6],
        };
        inform.ciaddr = '10.0.0.20';
        server.handleInform(inform);
        assert.equal(sent.at(-1).host, '10.0.0.20');
        assert.equal(sent.at(-1).packet.yiaddr, '0.0.0.0');
        assert.equal(sent.at(-1).packet.options[51], undefined);
    });

    it('routes NAK messages through giaddr or the limited broadcast address', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
        });
        const sent = [];

        server._send = (host, packet) => sent.push({
            host,
            packet,
        });

        const local = discover('00:00:00:00:00:01');

        server.sendNak(local, 'invalid request');
        assert.equal(sent.at(-1).host, '255.255.255.255');

        const relayed = discover('00:00:00:00:00:02');

        relayed.giaddr = '10.0.0.254';
        server.sendNak(relayed, 'invalid request');
        assert.equal(sent.at(-1).host, '10.0.0.254');
    });

    it('echoes Relay Agent Information verbatim and exposes parsed suboptions', () => {

        let relayInfo;
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
            hostname(packet) {

                relayInfo = packet.relayAgentInformation;

                return 'relayed';
            },
            forceOptions: ['hostname'],
        });
        let sent;

        server._send = (host, packet) => {

            sent = {
                host,
                packet,
            };
        };

        const request = discover('00:00:00:00:00:01');

        request.giaddr = '10.0.0.254';
        request.options[82] = [1, 3, 0, 1, 2, 2, 2, 0xaa, 0xbb];
        server.handleDiscover(request);
        assert.equal(sent.host, '10.0.0.254');
        assert.deepEqual(sent.packet.options[82], request.options[82]);
        assert.deepEqual(relayInfo.circuitId, Uint8Array.from([0, 1, 2]));
        assert.deepEqual(relayInfo.remoteId, Uint8Array.from([0xaa, 0xbb]));
    });

    it('separates identical client identifiers received through different relays', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.11'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
        });
        const offers = [];

        server._send = (host, packet) => offers.push(packet.yiaddr);

        const first = discover('00:00:00:00:00:01');

        first.giaddr = '10.0.0.253';
        first.options[61] = 'shared-id';
        first.options[82] = [1, 1, 1];
        server.handleDiscover(first);

        const second = discover('00:00:00:00:00:02');

        second.giaddr = '10.0.0.254';
        second.options[61] = 'shared-id';
        second.options[82] = [1, 1, 2];
        server.handleDiscover(second);
        assert.deepEqual(offers, ['10.0.0.10', '10.0.0.11']);
        assert.equal(server.leases.size, 2);
    });

    it('reports malformed Relay Agent Information without throwing', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
        });
        const errors = [];

        server.on('error', (error) => errors.push(error));

        const request = discover('00:00:00:00:00:01');

        request.giaddr = '10.0.0.254';
        request.options[82] = [1, 3, 1];
        assert.doesNotThrow(() => server.handleDiscover(request));
        assert.match(errors[0].message, /Truncated Relay Agent/);
    });

    it('keeps lease state bounded during an address-exhaustion flood', () => {

        const server = new Server({
            range: ['10.0.0.10', '10.0.0.12'],
            server: '10.0.0.1',
            randomIP: false,
            logger: silentLogger,
        });

        server._send = () => {};
        for (let index = 0; index < 256; index += 1) {
            const mac = `02:00:00:00:${(index >>> 8).toString(16).padStart(2, '0')}:${(index & 0xff).toString(16).padStart(2, '0')}`;

            server.handleDiscover(discover(mac));
        }
        assert.equal(server.leases.size, 3);
        assert.deepEqual([...server.leases.values()].map((lease) => lease.address), ['10.0.0.10', '10.0.0.11', '10.0.0.12']);
    });
});
