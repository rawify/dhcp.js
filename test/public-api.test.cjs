const assert = require('node:assert/strict');
const { describe, it } = require('node:test');

describe('public API', () => {

    it('retains all legacy factories and message constants', async () => {

        const commonjs = require('../dist/cjs/index.js');
        const esm = await import('../dist/esm/index.js');

        for (const api of [commonjs, esm]) {
            assert.equal(typeof api.createServer, 'function');
            assert.equal(typeof api.createClient, 'function');
            assert.equal(typeof api.createBroadcastHandler, 'function');
            assert.deepEqual(
                [api.DHCPDISCOVER, api.DHCPOFFER, api.DHCPREQUEST, api.DHCPDECLINE, api.DHCPACK, api.DHCPNAK, api.DHCPRELEASE, api.DHCPINFORM],
                [1, 2, 3, 4, 5, 6, 7, 8],
            );
        }
    });

    it('creates a listen-only handler without server configuration', () => {

        const { createBroadcastHandler, silentLogger } = require('../dist/cjs/index.js');
        const watcher = createBroadcastHandler({ logger: silentLogger });

        assert.equal(typeof watcher.listen, 'function');
    });

    it('indexes client identifiers as attributes rather than server config', () => {

        const { attributeOptions, configOptions } = require('../dist/cjs/index.js');

        assert.equal(attributeOptions.vendorClassId, 60);
        assert.equal(attributeOptions.clientId, 61);
        assert.equal(configOptions.vendorClassId, undefined);
        assert.equal(configOptions.clientId, undefined);
    });
});
