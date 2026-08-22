const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { LeaseManager } = require('../dist/cjs/lease-manager.js');
const { PoolExhaustedError } = require('../dist/cjs/errors.js');

describe('LeaseManager', () => {

    it('uses every address in an inclusive pool exactly once', () => {

        const manager = new LeaseManager({
            range: ['10.0.0.10', '10.0.0.11'],
            random: false,
        });
        const first = manager.select('00:00:00:00:00:01');

        manager.bind('00:00:00:00:00:01', first, 60, '10.0.0.1');

        const second = manager.select('00:00:00:00:00:02');

        assert.deepEqual([first, second], ['10.0.0.10', '10.0.0.11']);
    });

    it('terminates with PoolExhaustedError when all addresses are bound', () => {

        const manager = new LeaseManager({
            range: ['10.0.0.10', '10.0.0.10'],
            random: true,
        });

        manager.bind('00:00:00:00:00:01', manager.select('00:00:00:00:00:01'), 60, '10.0.0.1');
        assert.throws(() => manager.select('00:00:00:00:00:02'), PoolExhaustedError);
    });

    it('does not allocate static reservations or the server address dynamically', () => {

        const manager = new LeaseManager({
            range: ['10.0.0.1', '10.0.0.3'],
            serverAddress: '10.0.0.1',
            random: false,
            staticBindings: { '00:00:00:00:00:AA': '10.0.0.2' },
        });

        assert.equal(manager.select('00:00:00:00:00:BB'), '10.0.0.3');
        assert.equal(manager.select('00:00:00:00:00:AA'), '10.0.0.2');
    });

    it('rejects duplicate static addresses and server-address conflicts', () => {

        assert.throws(() => new LeaseManager({
            range: ['10.0.0.1', '10.0.0.3'],
            staticBindings: {
                '00:00:00:00:00:01': '10.0.0.2',
                '00:00:00:00:00:02': '10.0.0.2',
            },
        }), /assigned to both/);
        assert.throws(() => new LeaseManager({
            range: ['10.0.0.1', '10.0.0.3'],
            serverAddress: '10.0.0.1',
            staticBindings: { '00:00:00:00:00:01': '10.0.0.1' },
        }), /conflicts/);
    });

    it('reclaims an expired lease based on bindTime', () => {

        let now = new Date('2026-01-01T00:00:00Z');
        const manager = new LeaseManager({
            range: ['10.0.0.10', '10.0.0.10'],
            random: false,
            now: () => now,
        });

        manager.bind('00:00:00:00:00:01', '10.0.0.10', 10, '10.0.0.1');
        now = new Date('2026-01-01T00:00:11Z');
        assert.equal(manager.select('00:00:00:00:00:02'), '10.0.0.10');
    });

    it('releases quarantined network conflicts after the hold time', () => {

        let now = new Date('2026-01-01T00:00:00Z');
        const manager = new LeaseManager({
            range: ['10.0.0.10', '10.0.0.10'],
            random: false,
            now: () => now,
        });

        manager.quarantine('10.0.0.10', 10);
        assert.throws(() => manager.select('00:00:00:00:00:01'), PoolExhaustedError);

        now = new Date('2026-01-01T00:00:11Z');
        assert.equal(manager.select('00:00:00:00:00:01'), '10.0.0.10');
    });

    it('honors a free requested address and reuses a known lease', () => {

        const manager = new LeaseManager({
            range: ['10.0.0.10', '10.0.0.20'],
            random: false,
        });

        assert.equal(manager.select('00:00:00:00:00:01', '10.0.0.17'), '10.0.0.17');
        manager.bind('00:00:00:00:00:01', '10.0.0.17', 60, '10.0.0.1');
        assert.equal(manager.select('00:00:00:00:00:01'), '10.0.0.17');
    });
});
