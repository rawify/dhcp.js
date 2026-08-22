import type { LogContext, Logger, LogLevel } from './types.js';

const LEVELS: Record<Exclude<LogLevel, 'silent'>, number> = {
    debug: 10,
    info: 20,
    warn: 30,
    error: 40,
};

export class ConsoleLogger implements Logger {

    readonly #level: LogLevel;

    public constructor(level: LogLevel = 'info') {

        this.#level = level;
    }

    public debug(message: string, context?: LogContext): void {

        this.#write('debug', message, context);
    }

    public info(message: string, context?: LogContext): void {

        this.#write('info', message, context);
    }

    public warn(message: string, context?: LogContext): void {

        this.#write('warn', message, context);
    }

    public error(message: string, context?: LogContext): void {

        this.#write('error', message, context);
    }

    #write(level: Exclude<LogLevel, 'silent'>, message: string, context?: LogContext): void {

        if (this.#level === 'silent' || LEVELS[level] < LEVELS[this.#level]) {
            return;
        }

        const entry = {
            time: new Date().toISOString(),
            level,
            component: 'dhcp',
            message,
            ...context,
        };
        const output = JSON.stringify(entry);

        if (level === 'error') {
            console.error(output);
        } else if (level === 'warn') {
            console.warn(output);
        } else {
            console.log(output);
        }
    }
}

export const silentLogger: Logger = {
    debug() {},
    info() {},
    warn() {},
    error() {},
};

export function resolveLogger(logger?: Logger, level?: LogLevel): Logger {

    return logger ?? new ConsoleLogger(level);
}
