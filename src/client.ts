import dgram, { type RemoteInfo, type Socket } from 'node:dgram';
import { EventEmitter } from 'node:events';
import { networkInterfaces } from 'node:os';
import {
    BOOTREPLY, BOOTREQUEST, CLIENT_PORT, DEFAULT_DHCP_MESSAGE_SIZE, DHCPACK, DHCPDISCOVER, DHCPFORCERENEW, DHCPNAK, DHCPRELEASE,
    DHCPREQUEST, DHCPOFFER, INADDR_ANY, INADDR_BROADCAST, SERVER_PORT,
} from './constants.js';
import { ConfigurationError, ProtocolError } from './errors.js';
import { createLease, normalizeMac } from './lease-manager.js';
import { resolveLogger } from './logger.js';
import { createOptionLookup, createOptionRegistry, type OptionRegistry } from './options.js';
import { format, parse } from './protocol.js';
import {
    broadcastFromIpCIDR, CIDRFromNetmask, formatIp, gatewayFromIpCIDR, netmaskFromIP,
} from './tools.js';
import type {
    ClientConfig, DhcpOptions, DhcpPacket, Lease, ListenOptions, Logger, OptionValue,
} from './types.js';

const DEFAULT_FEATURES = [1, 3, 51, 54, 6] as const;

export class Client extends EventEmitter {

    public readonly logger: Logger;
    readonly #socket: Socket;
    readonly #config: ClientConfig;
    readonly #state = createLease();
    readonly #timers = new Set<NodeJS.Timeout>();
    readonly #optionRegistry: OptionRegistry;
    readonly #configOptions: Readonly<Record<string, number>>;

    public constructor(config: ClientConfig = {}, socket = dgram.createSocket('udp4')) {

        super();
        this.#config = config;
        this.#optionRegistry = createOptionRegistry(config.optionDefinitions);
        this.#configOptions = createOptionLookup(this.#optionRegistry, 'config');
        this.logger = resolveLogger(config.logger, config.logLevel);
        this.#socket = socket;
        this.#socket.on('message', (buffer, remote) => this.handleBuffer(buffer, remote));
        this.#socket.on('listening', () => {

            this.logger.info('DHCP client socket listening', { address: this.#socket.address() });
            this.emit('listening', this.#socket);
        });
        this.#socket.on('error', (error) => this.reportError(error));
    }

    public get _sock(): Socket {

        return this.#socket;
    }

    public get _conf(): ClientConfig {

        return this.#config;
    }

    public get _state(): Lease {

        return this.#state;
    }

    public get state(): Readonly<Lease> {

        return this.#state;
    }

    public config(key: 'mac'): string;
    public config(key: 'features'): readonly number[];
    public config(key: 'mac' | 'features'): string | readonly number[] {

        if (key === 'mac') {
            if (this.#config.mac) {
                return normalizeMac(this.#config.mac);
            }

            const macs = new Set<string>();

            for (const addresses of Object.values(networkInterfaces())) {
                for (const address of addresses ?? []) {
                    if (address.family === 'IPv4' && !address.internal && address.mac && address.mac !== '00:00:00:00:00:00') {
                        macs.add(normalizeMac(address.mac));
                    }
                }
            }
            if (macs.size === 0) {
                throw new ConfigurationError('No external IPv4 network interface with a MAC address was found');
            }
            if (macs.size > 1) {
                throw new ConfigurationError('Multiple network interfaces found; set the client MAC address explicitly');
            }

            return [...macs][0] as string;
        }

        const result = new Set<number>(DEFAULT_FEATURES);

        for (const feature of this.#config.features ?? []) {
            const id = this.#configOptions[feature];

            if (id === undefined) {
                throw new ConfigurationError(`Unknown DHCP option: ${feature}`);
            }
            result.add(id);
        }

        return [...result];
    }

    public sendDiscover(): void {

        this.clearTimers();

        const packet = this.createRequest({
            53: DHCPDISCOVER,
            57: this.maximumMessageSize(),
            55: this.config('features'),
            ...this.identityOptions(true),
        });

        packet.xid = this.#state.xid++;
        this.#state.state = 'SELECTING';
        this.#state.tries = 0;
        this.emitState('DISCOVER', packet);
        this._send(INADDR_BROADCAST, packet);
    }

    public handleOffer(response: DhcpPacket): void {

        if (this.#state.state !== 'SELECTING') {
            return;
        }
        if (!this.matchesClientIdentifier(response)) {
            return;
        }

        const server = response.options[54];

        if (typeof server !== 'string') {
            this.reportError(new ProtocolError('DHCPOFFER has no server identifier'), response);

            return;
        }
        this.#state.server = server;
        this.#state.address = response.yiaddr;
        this.emitState('OFFER', response);
        this.sendRequest(response);
    }

    public sendRequest(offer: DhcpPacket): void {

        const address = this.#state.address ?? offer.yiaddr;
        const server = this.#state.server ?? (typeof offer.options[54] === 'string' ? offer.options[54] : null);

        if (!address || !server) {
            throw new ProtocolError('Cannot request an incomplete DHCP offer');
        }
        this.#state.address = address;
        this.#state.server = server;
        this.#state.state = 'REQUESTING';
        this.#state.tries = 0;

        const packet = this.createRequest({
            53: DHCPREQUEST,
            57: this.maximumMessageSize(),
            55: this.config('features'),
            50: address,
            54: server,
            ...this.identityOptions(true),
        });

        packet.xid = offer.xid;
        this.emitState('REQUEST', packet);
        this._send(INADDR_BROADCAST, packet);
    }

    public handleAck(response: DhcpPacket): void {

        if (!this.matchesClientIdentifier(response)) {
            return;
        }
        if (response.options[53] === DHCPNAK) {
            this.clearTimers();
            this.#state.state = 'INIT';
            this.#state.address = null;
            this.emit('nak', response);
            this.emitState('NAK', response);

            return;
        }
        if (response.options[53] !== DHCPACK) {
            return;
        }

        const previousAddress = this.#state.state === 'BOUND' || this.#state.state === 'RENEWING' || this.#state.state === 'REBINDING'
            ? this.#state.address
            : null;

        this.#state.bindTime = new Date();
        this.#state.state = 'BOUND';
        if (response.yiaddr !== INADDR_ANY) {
            this.#state.address = response.yiaddr;
        }

        const leasePeriod = numberOption(response, 51) ?? this.#state.leasePeriod;

        this.#state.leasePeriod = leasePeriod;
        this.#state.renewPeriod = numberOption(response, 58) ?? Math.floor(leasePeriod * 0.5);
        this.#state.rebindPeriod = numberOption(response, 59) ?? Math.floor(leasePeriod * 0.875);

        const server = response.options[54];

        if (typeof server === 'string') {
            this.#state.server = server;
        }
        this.#state.options = this.mapOptions(response.options);
        this.addDerivedOptions();
        if (this.#config.autoRenew !== false) {
            this.scheduleLeaseTimers();
        }
        this.emitState('ACK', response);
        if (previousAddress && this.#state.address && previousAddress !== this.#state.address) {
            this.emit('addressChanged', previousAddress, this.#state.address, this.#state);
        }
        this.emit('bound', this.#state);
    }

    public sendRelease(_request?: DhcpPacket): void {

        if (!this.#state.address || !this.#state.server) {
            throw new ProtocolError('Cannot release an unbound DHCP lease');
        }

        const packet = this.createRequest({
            53: DHCPRELEASE,
            54: this.#state.server,
            ...this.identityOptions(false),
        });

        packet.xid = this.#state.xid++;
        packet.ciaddr = this.#state.address;
        this.clearTimers();
        this.#state.bindTime = null;
        this.#state.state = 'RELEASED';
        this.emitState('RELEASE', packet);
        this._send(this.#state.server, packet);
        this.emit('released', this.#state);
    }

    public sendRenew(): void {

        if (!this.#state.address || !this.#state.server) {
            throw new ProtocolError('Cannot renew an unbound DHCP lease');
        }

        const packet = this.createRequest({
            53: DHCPREQUEST,
            55: this.config('features'),
            ...this.identityOptions(true),
        });

        packet.xid = this.#state.xid++;
        packet.ciaddr = this.#state.address;
        this.#state.state = 'RENEWING';
        this.#state.tries++;
        this.emitState('RENEW', packet);
        this._send(this.#state.server, packet);
    }

    public sendRebind(): void {

        if (!this.#state.address) {
            throw new ProtocolError('Cannot rebind an unbound DHCP lease');
        }

        const packet = this.createRequest({
            53: DHCPREQUEST,
            55: this.config('features'),
            ...this.identityOptions(true),
        });

        packet.xid = this.#state.xid++;
        packet.ciaddr = this.#state.address;
        this.#state.state = 'REBINDING';
        this.#state.tries++;
        this.emitState('REBIND', packet);
        this._send(INADDR_BROADCAST, packet);
    }

    public handleForceRenew(response: DhcpPacket): void {

        if (this.#state.state !== 'BOUND') {
            this.logger.debug('Ignoring DHCPFORCERENEW without a bound lease');

            return;
        }

        const configuredDelay = this.#config.forceRenewDelay;
        const delay = typeof configuredDelay === 'function'
            ? configuredDelay()
            : (configuredDelay ?? 1 + Math.floor(Math.random() * 10));

        if (!Number.isFinite(delay) || delay < 0) {
            this.reportError(new ConfigurationError('forceRenewDelay must return a non-negative number'), response);

            return;
        }
        this.emitState('FORCERENEW', response);
        this.emit('forceRenew', response);
        if (delay === 0) {
            this.sendRenew();
        } else {
            this.schedule(delay, () => this.sendRenew());
        }
    }

    public listen(port?: number, host?: string, callback?: () => void): void;
    public listen(options?: ListenOptions, callback?: () => void): void;
    public listen(portOrOptions: number | ListenOptions = CLIENT_PORT, hostOrCallback: string | (() => void) = INADDR_ANY, callback?: () => void): void {

        const port = typeof portOrOptions === 'number' ? portOrOptions : (portOrOptions.port ?? CLIENT_PORT);
        const host = typeof portOrOptions === 'number'
            ? (typeof hostOrCallback === 'string' ? hostOrCallback : INADDR_ANY)
            : (portOrOptions.host ?? INADDR_ANY);
        const done = typeof hostOrCallback === 'function' ? hostOrCallback : callback;

        this.#socket.bind(port, host, () => {

            this.#socket.setBroadcast(true);
            done?.();
        });
    }

    public close(callback?: () => void): void {

        this.clearTimers();
        this.#socket.close(callback);
    }

    public _send(host: string, packet: DhcpPacket): void {

        let buffer: Buffer;

        try {
            buffer = format(packet, this.maximumMessageSize(), this.#optionRegistry).toBuffer();
        } catch (error) {
            this.reportError(asError(error), packet);

            return;
        }
        this.#socket.send(buffer, SERVER_PORT, host, (error, bytes) => {

            if (error) {
                this.reportError(error, packet);
            } else {
                this.logger.debug('DHCP client packet sent', {
                    bytes,
                    host,
                    port: SERVER_PORT,
                    type: packet.options[53],
                });
            }
        });
    }

    private handleBuffer(buffer: Buffer, remote: RemoteInfo): void {

        let response: DhcpPacket;

        try {
            response = parse(buffer, this.#optionRegistry);
            if (response.op !== BOOTREPLY) {
                throw new ProtocolError('Expected a BOOTREPLY packet');
            }
            if (!response.options[53]) {
                throw new ProtocolError('DHCP packet has no message type');
            }
        } catch (error) {
            this.reportError(asError(error), { remote });

            return;
        }
        this.logger.debug('DHCP client packet received', {
            bytes: buffer.length,
            remote: remote.address,
            type: response.options[53],
        });
        this.emit('message', response);
        if (response.options[53] === DHCPOFFER) {
            this.handleOffer(response);
        } else if (response.options[53] === DHCPACK || response.options[53] === DHCPNAK) {
            this.handleAck(response);
        } else if (response.options[53] === DHCPFORCERENEW) {
            this.handleForceRenew(response);
        }
    }

    private createRequest(options: DhcpOptions): DhcpPacket {

        return {
            op: BOOTREQUEST,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid: this.#state.xid,
            secs: 0,
            flags: 0,
            ciaddr: INADDR_ANY,
            yiaddr: INADDR_ANY,
            siaddr: INADDR_ANY,
            giaddr: INADDR_ANY,
            chaddr: this.config('mac'),
            sname: '',
            file: '',
            options,
        };
    }

    private identityOptions(includeVendorClass: boolean): DhcpOptions {

        const result: DhcpOptions = { 61: this.#config.clientId ?? this.config('mac') };

        if (includeVendorClass && this.#config.vendorClassId) {
            result[60] = this.#config.vendorClassId;
        }

        return result;
    }

    private maximumMessageSize(): number {

        const value = this.#config.maxMessageSize ?? DEFAULT_DHCP_MESSAGE_SIZE;

        if (!Number.isInteger(value) || value < DEFAULT_DHCP_MESSAGE_SIZE || value > 65507) {
            throw new ConfigurationError(`maxMessageSize must be between ${DEFAULT_DHCP_MESSAGE_SIZE} and 65507 bytes`);
        }

        return value;
    }

    private matchesClientIdentifier(packet: DhcpPacket): boolean {

        const received = packet.options[61];

        if (received === undefined) {
            return true;
        }

        const expected = this.#config.clientId ?? this.config('mac');

        if (received === expected) {
            return true;
        }
        this.logger.warn('Ignoring DHCP response with a mismatched client identifier', { received });

        return false;
    }

    private emitState(state: string, packet: DhcpPacket): void {

        this.emit('stage', state, packet);
        this.emit('state', state, packet);
    }

    private mapOptions(received: DhcpOptions): Record<string, OptionValue> {

        const mapped: Record<string, OptionValue> = {};

        for (const [rawId, value] of Object.entries(received)) {
            const id = Number(rawId);

            if ([51, 53, 58, 59].includes(id)) {
                continue;
            }

            const definition = this.#optionRegistry[id];

            if (!definition) {
                continue;
            }

            const key = definition.config ?? definition.attr;

            if (key === undefined) {
                continue;
            }
            mapped[key] = definition.enum && typeof value === 'number' ? (definition.enum[value] ?? value) : value;
        }

        return mapped;
    }

    private addDerivedOptions(): void {

        if (!this.#state.address) {
            return;
        }
        if (!this.#state.options.netmask) {
            this.#state.options.netmask = formatIp(netmaskFromIP(this.#state.address));
        }

        const cidr = CIDRFromNetmask(String(this.#state.options.netmask));

        if (!this.#state.options.router) {
            this.#state.options.router = formatIp(gatewayFromIpCIDR(this.#state.address, cidr));
        }
        if (!this.#state.options.broadcast) {
            this.#state.options.broadcast = formatIp(broadcastFromIpCIDR(this.#state.address, cidr));
        }
    }

    private scheduleLeaseTimers(): void {

        this.clearTimers();
        this.schedule(this.#state.renewPeriod, () => {

            if (this.#state.state === 'BOUND') {
                this.sendRenew();
            }
        });
        this.schedule(this.#state.rebindPeriod, () => {

            if (this.#state.state === 'BOUND' || this.#state.state === 'RENEWING') {
                this.sendRebind();
            }
        });
        this.schedule(this.#state.leasePeriod, () => {

            this.#state.state = 'EXPIRED';
            this.#state.address = null;
            this.emit('expired', this.#state);
        });
    }

    private schedule(seconds: number, callback: () => void): void {

        const timer = setTimeout(() => {

            this.#timers.delete(timer);
            callback();
        }, Math.max(0, seconds * 1000));

        timer.unref();
        this.#timers.add(timer);
    }

    private clearTimers(): void {

        for (const timer of this.#timers) {
            clearTimeout(timer);
        }
        this.#timers.clear();
    }

    private reportError(error: Error, context?: unknown): void {

        this.logger.error(error.message, {
            error: error.name,
            context,
        });
        if (this.listenerCount('error') > 0) {
            this.emit('error', error, context);
        }
    }
}

function numberOption(packet: DhcpPacket, id: number): number | undefined {

    const value = packet.options[id];

    return typeof value === 'number' ? value : undefined;
}

function asError(value: unknown): Error {

    return value instanceof Error ? value : new Error(String(value));
}
