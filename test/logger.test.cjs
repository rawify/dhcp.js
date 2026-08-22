const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { ConsoleLogger } = require('../dist/cjs/logger.js');

describe('ConsoleLogger', () => {

    it('writes structured entries at or above the selected level', () => {

        const originalLog = console.log;
        const originalWarn = console.warn;
        const entries = [];

        console.log = (value) => entries.push(JSON.parse(value));
        console.warn = (value) => entries.push(JSON.parse(value));
        try {
            const logger = new ConsoleLogger('info');

            logger.debug('hidden');
            logger.info('started', { port: 67 });
            logger.warn('low pool', { available: 1 });
        } finally {
            console.log = originalLog;
            console.warn = originalWarn;
        }
        assert.equal(entries.length, 2);
        assert.deepEqual(entries.map(({ level, message }) => ({
            level,
            message,
        })), [
            {
                level: 'info',
                message: 'started',
            },
            {
                level: 'warn',
                message: 'low pool',
            },
        ]);
        assert.equal(entries[0].port, 67);
    });
});
