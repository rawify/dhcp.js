const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
    RELAY_AGENT_CIRCUIT_ID,
    RELAY_AGENT_REMOTE_ID,
    decodeCiscoRemoteId,
    decodeRelayAgentInformation,
    encodeRelayAgentInformation,
    relayAgentIdentifierBytes,
    relayAgentIdentifierEquals,
} = require('../dist/cjs/relay-agent.js');
const protocol = require('../dist/cjs/protocol.js');

describe('Relay Agent Information', () => {

    it('preserves ordered opaque suboptions and exposes common identifiers', () => {

        const encoded = encodeRelayAgentInformation([
            {
                code: RELAY_AGENT_CIRCUIT_ID,
                value: Uint8Array.from([0, 1, 2]),
            },
            {
                code: RELAY_AGENT_REMOTE_ID,
                value: Uint8Array.from([0xaa, 0xbb]),
            },
            {
                code: 9,
                value: Uint8Array.from([9, 8, 7]),
            },
            {
                code: 151,
                value: Uint8Array.from([0, 0x76, 0x70, 0x6e]),
            },
        ]);
        const decoded = decodeRelayAgentInformation(encoded);

        assert.deepEqual(decoded.circuitId, Uint8Array.from([0, 1, 2]));
        assert.deepEqual(decoded.remoteId, Uint8Array.from([0xaa, 0xbb]));
        assert.deepEqual(decoded.suboptions.map(({ code }) => code), [1, 2, 9, 151]);
        assert.deepEqual(encodeRelayAgentInformation(decoded.suboptions), encoded);
    });

    it('rejects empty and truncated relay information', () => {

        assert.throws(() => decodeRelayAgentInformation([]), /at least one/);
        assert.throws(() => decodeRelayAgentInformation([1, 3, 1]), /Truncated/);
        assert.throws(() => decodeRelayAgentInformation([0, 0]), /Invalid/);
        assert.throws(() => decodeRelayAgentInformation([255, 0]), /Invalid/);
        assert.throws(() => encodeRelayAgentInformation([]), /at least one/);
        assert.throws(() => encodeRelayAgentInformation([{
            code: 255,
            value: new Uint8Array(),
        }]), /Invalid/);
    });

    it('matches explicit byte encodings and decodes Cisco Remote-ID envelopes separately', () => {

        assert.deepEqual(relayAgentIdentifierBytes({ hex: '00aaff' }), Uint8Array.from([0, 0xaa, 0xff]));
        assert.deepEqual(relayAgentIdentifierBytes({ base64: 'AKr/' }), Uint8Array.from([0, 0xaa, 0xff]));
        assert.equal(relayAgentIdentifierEquals(Uint8Array.from([0, 0xaa]), { hex: '00aa' }), true);
        assert.equal(relayAgentIdentifierEquals(Uint8Array.from([0, 0xab]), { hex: '00aa' }), false);
        assert.deepEqual(decodeCiscoRemoteId([1, 3, 0xaa, 0xbb, 0xcc]), {
            subtype: 1,
            value: Uint8Array.from([0xaa, 0xbb, 0xcc]),
        });
        assert.throws(() => relayAgentIdentifierBytes({ hex: 'abc' }), /complete bytes/);
        assert.throws(() => decodeCiscoRemoteId([1, 2, 0xaa]), /Invalid/);
    });

    it('writes option 82 last before the end option', () => {

        const packet = {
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
            giaddr: '10.0.0.254',
            chaddr: '00-00-00-00-00-01',
            sname: '',
            file: '',
            options: {
                53: 2,
                209: Uint8Array.from([1]),
                82: [1, 1, 7],
            },
        };
        const wire = protocol.format(packet).toBuffer();

        assert.deepEqual([...wire.subarray(-6)], [82, 3, 1, 1, 7, 255]);
    });
});
