const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { describe, it } = require('node:test');
const {
    ServerAuthenticator,
    authenticationMessageForMac,
    computeDelayedAuthenticationMac,
    createDelayedAuthenticationRequest,
    encodeAuthentication,
    parseAuthentication,
} = require('../dist/cjs/authentication.js');
const protocol = require('../dist/cjs/protocol.js');
const { Server } = require('../dist/cjs/server.js');
const { silentLogger } = require('../dist/cjs/logger.js');

function packet(type = 1, extra = {}) {

    return {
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
        chaddr: '00-00-00-00-00-01',
        sname: '',
        file: '',
        options: {
            53: type,
            61: 'client-1',
            ...extra,
        },
    };
}

function delayedOption(replay, secretId, mac = Buffer.alloc(16)) {

    const information = Buffer.alloc(20);

    information.writeUInt32BE(secretId, 0);
    Buffer.from(mac).copy(information, 4);

    return encodeAuthentication({
        protocol: 1,
        algorithm: 1,
        replayDetectionMethod: 0,
        replay,
        information,
    });
}

function sign(packetValue, replay, key) {

    packetValue.options[90] = delayedOption(replay, key.secretId);

    const unsigned = protocol.format(packetValue).toBuffer();

    packetValue.options[90] = delayedOption(replay, key.secretId, computeDelayedAuthenticationMac(unsigned, key.secret));

    return protocol.format(packetValue).toBuffer();
}

class FakeSocket extends EventEmitter {

    constructor() {

        super();
        this.sent = [];
    }

    address() {

        return {
            address: '0.0.0.0',
            family: 'IPv4',
            port: 1067,
        };
    }

    bind(port, host, callback) {

        this.emit('listening');
        callback();
    }

    setBroadcast() {}

    send(buffer, port, host, callback) {

        this.sent.push({
            buffer,
            port,
            host,
        });
        callback(null, buffer.length);
    }

    close(callback) {

        callback?.();
        this.emit('close');
    }
}

describe('RFC 3118 authentication', () => {

    it('parses configuration tokens and delayed authentication', () => {

        const token = parseAuthentication([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, ...Buffer.from('secret')]);

        assert.equal(token.protocol, 0);
        assert.equal(token.replay, 1n);
        assert.equal(Buffer.from(token.information).toString(), 'secret');

        const request = parseAuthentication(createDelayedAuthenticationRequest(2n));

        assert.equal(request.protocol, 1);
        assert.equal(request.request, true);

        const delayed = parseAuthentication(delayedOption(3n, 7));

        assert.equal(delayed.secretId, 7);
        assert.equal(delayed.mac.length, 16);
    });

    it('normalizes relay-mutated fields and option 82 for HMAC input', () => {

        const direct = packet(3, { 90: delayedOption(5n, 7) });
        const relayed = {
            ...direct,
            hops: 4,
            giaddr: '10.0.0.254',
            options: {
                ...direct.options,
                82: [1, 1, 9],
            },
        };

        assert.deepEqual(
            authenticationMessageForMac(protocol.format(direct).toBuffer()),
            authenticationMessageForMac(protocol.format(relayed).toBuffer()),
        );

        const padded = Buffer.concat([protocol.format(direct).toBuffer(), Buffer.from([0, 0, 0])]);

        assert.deepEqual(authenticationMessageForMac(padded).subarray(-4), Buffer.from([255, 0, 0, 0]));
    });

    it('validates token credentials with replay protection', () => {

        const authenticator = new ServerAuthenticator({
            mode: 'token',
            token: 'shared-token',
        });
        const request = packet(1, {
            90: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, ...Buffer.from('shared-token')],
        });
        const wire = protocol.format(request).toBuffer();

        assert.equal(authenticator.authenticate(request, wire).accepted, true);
        assert.match(authenticator.authenticate(request, wire).reason, /Replayed/);

        const wrong = packet(1, { 90: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, ...Buffer.from('wrong')] });

        assert.match(authenticator.authenticate(wrong, protocol.format(wrong).toBuffer()).reason, /Invalid/);
    });

    it('validates delayed HMAC-MD5 and rejects replayed or modified packets', () => {

        const key = {
            secretId: 7,
            secret: 'individual-client-secret',
        };
        const authenticator = new ServerAuthenticator({
            mode: 'delayed',
            getKey: () => key,
        });
        const request = packet(3);
        const wire = sign(request, 10n, key);
        const decoded = protocol.parse(wire);

        assert.equal(authenticator.authenticate(decoded, wire).accepted, true);
        assert.match(authenticator.authenticate(decoded, wire).reason, /Replayed/);

        const modified = Buffer.from(sign(packet(3), 11n, key));

        modified[4] ^= 1;

        const modifiedPacket = protocol.parse(modified);

        assert.match(authenticator.authenticate(modifiedPacket, modified).reason, /Invalid.*MAC/);
    });

    it('rejects unauthenticated network packets before message handling', () => {

        const socket = new FakeSocket();
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
            authentication: {
                mode: 'token',
                token: 'shared-token',
            },
        }, false, socket);
        let messages = 0;
        const failures = [];

        server.on('message', () => {

            messages += 1;
        });
        server.on('authenticationFailed', (reason) => failures.push(reason));
        server.listen(1067);
        socket.emit('message', protocol.format(packet()).toBuffer(), {
            address: '0.0.0.0',
            family: 'IPv4',
            port: 68,
            size: 0,
        });
        assert.equal(messages, 0);
        assert.equal(socket.sent.length, 0);
        assert.match(failures[0], /Missing/);

        const malformed = packet(1, { 90: [1, 1, 0] });

        socket.emit('message', protocol.format(malformed).toBuffer(), {
            address: '0.0.0.0',
            family: 'IPv4',
            port: 68,
            size: 0,
        });
        assert.match(failures[1], /at least 11 bytes/);
        server.close();
    });

    it('signs delayed-authentication server replies', () => {

        const key = {
            secretId: 7,
            secret: 'individual-client-secret',
        };
        const socket = new FakeSocket();
        const server = new Server({
            range: ['10.0.0.10', '10.0.0.10'],
            server: '10.0.0.1',
            logger: silentLogger,
            authentication: {
                mode: 'delayed',
                getKey: () => key,
            },
        }, false, socket);

        server.listen(1067);

        const discover = packet(1, { 90: createDelayedAuthenticationRequest(1n) });

        socket.emit('message', protocol.format(discover).toBuffer(), {
            address: '0.0.0.0',
            family: 'IPv4',
            port: 68,
            size: 0,
        });
        assert.equal(socket.sent.length, 1);

        const offer = protocol.parse(socket.sent[0].buffer);

        assert.equal(offer.options[61], 'client-1');

        const authentication = parseAuthentication(offer.options[90]);

        assert.equal(authentication.secretId, 7);
        assert.deepEqual(
            Buffer.from(authentication.mac),
            Buffer.from(computeDelayedAuthenticationMac(socket.sent[0].buffer, key.secret)),
        );
        server.close();
    });
});
