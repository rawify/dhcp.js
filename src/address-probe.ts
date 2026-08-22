import { execFile } from 'node:child_process';
import dgram from 'node:dgram';
import { promisify } from 'node:util';
import type { DhcpPacket } from './types.js';

const execFileAsync = promisify(execFile);

export type AddressProbeResult = 'available' | 'in-use' | 'unknown';

export interface AddressProbeContext {
    readonly packet: DhcpPacket;
    readonly subnetId: string;
    readonly timeoutMs: number;
}

export interface AddressProbe {
    probe(address: string, context: AddressProbeContext): AddressProbeResult | Promise<AddressProbeResult>;
}

export class SystemArpProbe implements AddressProbe {

    public async probe(address: string, context: AddressProbeContext): Promise<AddressProbeResult> {

        await triggerNeighborResolution(address, context.timeoutMs);

        try {
            const { command, args } = neighborCommand(address);
            const { stdout, stderr } = await execFileAsync(command, args, {
                timeout: Math.max(100, context.timeoutMs),
                windowsHide: true,
            });

            return interpretNeighborOutput(process.platform, `${stdout}\n${stderr}`);
        } catch (error) {
            const output = commandErrorOutput(error);

            return output ? interpretNeighborOutput(process.platform, output) : 'unknown';
        }
    }
}

export function interpretNeighborOutput(platform: NodeJS.Platform, output: string): AddressProbeResult {

    const normalized = output.toLowerCase();

    if (
        normalized.includes('no entry')
        || normalized.includes('no arp entries')
        || normalized.includes('failed')
        || normalized.includes('incomplete')
    ) {
        return 'available';
    }

    if (
        /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/i.test(output)
        || (platform === 'linux' && normalized.includes('lladdr'))
    ) {
        return 'in-use';
    }

    return 'unknown';
}

async function triggerNeighborResolution(address: string, timeoutMs: number): Promise<void> {

    const socket = dgram.createSocket('udp4');

    try {
        await new Promise<void>((resolve) => {

            let settled = false;
            const finish = () => {

                if (settled) {
                    return;
                }

                settled = true;
                resolve();
            };
            const timer = setTimeout(finish, Math.max(25, timeoutMs));

            timer.unref();
            socket.once('error', finish);
            socket.send(Buffer.alloc(0), 9, address, (error) => {

                if (error) {
                    finish();
                }
            });
        });
    } finally {
        try {
            socket.close();
        } catch {
            // The socket may already be closed after a synchronous send error.
        }
    }
}

function commandErrorOutput(error: unknown): string {

    if (!error || typeof error !== 'object') {
        return '';
    }

    const value = error as { stdout?: unknown;
        stderr?: unknown; };

    return [value.stdout, value.stderr]
        .filter((part): part is string | Buffer => typeof part === 'string' || Buffer.isBuffer(part))
        .map((part) => part.toString())
        .join('\n');
}

function neighborCommand(address: string): { command: string;
    args: string[]; } {

    if (process.platform === 'linux') {
        return {
            command: 'ip',
            args: ['neigh', 'show', address],
        };
    }

    if (process.platform === 'win32') {
        return {
            command: 'arp',
            args: ['-a', address],
        };
    }

    return {
        command: 'arp',
        args: ['-n', address],
    };
}
