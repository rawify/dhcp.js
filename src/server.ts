import dgram, { type RemoteInfo, type Socket } from 'node:dgram';
import { EventEmitter } from 'node:events';
import {
    SystemArpProbe, type AddressProbe, type AddressProbeResult,
} from './address-probe.js';
import { ServerAuthenticator } from './authentication.js';
import {
    BOOTREPLY, BOOTREQUEST, CLIENT_PORT, DEFAULT_DHCP_MESSAGE_SIZE, DHCPACK, DHCPDECLINE, DHCPDISCOVER, DHCPFORCERENEW, DHCPINFORM,
    DHCPNAK, DHCPOFFER, DHCPRELEASE, DHCPREQUEST, INADDR_ANY, INADDR_BROADCAST, SERVER_PORT,
} from './constants.js';
import { ConfigurationError, PoolExhaustedError, ProtocolError } from './errors.js';
import { normalizeMac } from './lease-manager.js';
import { resolveLogger } from './logger.js';
import { createOptionLookup, createOptionRegistry, type OptionRegistry } from './options.js';
import { format, parse } from './protocol.js';
import { decodeRelayAgentInformation } from './relay-agent.js';
import { ServerSubnetRegistry, type ServerSubnetRuntime } from './server-subnets.js';
import { tools } from './tools.js';
import type {
    AckResponseOptions, ConfigValue, DhcpOptions, DhcpPacket, Lease, ListenOptions, Logger, OptionValue, ServerConfig,
} from './types.js';

const REQUIRED_RESPONSE_OPTIONS = [1, 3, 51, 54, 6] as const;

type SocketState = 'idle' | 'binding' | 'listening' | 'closing' | 'closed';

export class Server extends EventEmitter {

    public readonly tools = tools;
    public readonly logger: Logger;
    readonly #socket: Socket;
    readonly #config: ServerConfig;
    readonly #listenOnly: boolean;
    readonly #subnets: ServerSubnetRegistry;
    readonly #leaseKeysByMac = new Map<string, Map<string, string>>();
    readonly #optionRegistry: OptionRegistry;
    readonly #configOptions: Readonly<Record<string, number>>;
    readonly #authenticator: ServerAuthenticator | undefined;
    readonly #systemAddressProbe = new SystemArpProbe();
    readonly #responseMaximumSizes = new WeakMap<DhcpPacket, number>();
    #socketState: SocketState = 'idle';

    public constructor(config?: ServerConfig, listenOnly = false, socket = dgram.createSocket('udp4')) {

        super();
        this.#config = config ?? {
            range: [INADDR_ANY, INADDR_ANY],
            randomIP: false,
        };
        this.#listenOnly = listenOnly;
        this.#optionRegistry = createOptionRegistry(this.#config.optionDefinitions);
        this.#configOptions = createOptionLookup(this.#optionRegistry, 'config');
        this.logger = resolveLogger(this.#config.logger, this.#config.logLevel);
        this.#authenticator = this.#config.authentication ? new ServerAuthenticator(this.#config.authentication) : undefined;
        this.#subnets = new ServerSubnetRegistry(this.#config, this.#optionRegistry, this.#configOptions, this);
        this.#socket = socket;
        this.#socket.on('message', (buffer, remote) => this.handleBuffer(buffer, remote));
        this.#socket.on('listening', () => {

            this.#socketState = 'listening';
            this.logger.info('DHCP socket listening', { address: this.#socket.address() });
            this.emit('listening', this.#socket);
        });
        this.#socket.on('close', () => {

            this.#socketState = 'closed';
            this.emit('close');
        });
        this.#socket.on('error', (error) => this.reportError(error));
    }

    public get _sock(): Socket {

        return this.#socket;
    }

    public get _conf(): ServerConfig {

        return this.#config;
    }

    public get _state(): Record<string, Lease> {

        return this.#subnets.snapshot();
    }

    public get leases(): ReadonlyMap<string, Lease> {

        return this.#subnets.combinedLeases();
    }

    public leasesForSubnet(subnetId: string): ReadonlyMap<string, Lease> {

        const subnet = this.#subnets.byId(subnetId);

        if (!subnet) {
            throw new ConfigurationError(`Unknown DHCP subnet: ${subnetId}`);
        }

        return subnet.leases.leases;
    }

    public config(key: string, packet?: DhcpPacket): ConfigValue {

        const value = this.#subnets.resolve(key, packet, this);

        if (value === undefined) {
            throw new ConfigurationError(`Invalid or unset DHCP configuration option: ${key}`);
        }

        const definition = this.#optionRegistry[this.#configOptions[key] ?? -1];

        if (definition?.enum && typeof value === 'string') {
            const entry = Object.entries(definition.enum).find(([, name]) => name === value);

            if (!entry) {
                throw new ConfigurationError(`Invalid enum value for ${key}: ${value}`);
            }

            return Number(entry[0]);
        }

        return value as ConfigValue;
    }

    public _selectAddress(clientMac: string, requestedAddress?: string): string {

        return this.#subnets.defaultRuntime.leases.select(clientMac, requestedAddress);
    }

    public handleDiscover(request: DhcpPacket): void {

        try {
            this.decoratePacket(request);
            this.emitState('DISCOVER', request);

            const subnet = this.#subnets.runtime(request);
            const leaseKey = this.leaseKey(request, subnet);
            const staticAddress = this.#subnets.staticAddress(subnet, request, leaseKey);

            if (this.ignoreUnknownClient(subnet, request, staticAddress)) {
                return;
            }

            this.selectAndOfferAddress(request, subnet, leaseKey, staticAddress);
        } catch (error) {
            this.handleDiscoverError(error, request);
        }
    }

    public sendOffer(request: DhcpPacket): void {

        const subnet = this.#subnets.runtime(request);
        const lease = subnet.leases.get(this.leaseKey(request, subnet));

        if (!lease?.address) {
            this.reportError(new ProtocolError(`Cannot offer an address to ${request.chaddr} without a lease`), request);

            return;
        }

        const response = this.createResponse(request, lease.address, DHCPOFFER, this.getOptions({ 53: DHCPOFFER }, REQUIRED_RESPONSE_OPTIONS, this.numberListOption(request, 55), request));

        this.emitState('OFFER', response);
        this._send(this.responseHost(request), response);
    }

    public handleRequest(request: DhcpPacket): void {

        try {
            this.decoratePacket(request);

            const requestedServer = this.stringOption(request, 54);
            const ownServer = String(this.config('server', request));

            if (requestedServer && requestedServer !== ownServer) {
                this.logger.debug('Ignoring DHCPREQUEST for another server', {
                    client: request.chaddr,
                    requestedServer,
                });

                return;
            }
            this.emitState('REQUEST', request);

            const subnet = this.#subnets.runtime(request);
            const leaseKey = this.leaseKey(request, subnet);
            const requestedAddress = this.stringOption(request, 50) ?? (request.ciaddr !== INADDR_ANY ? request.ciaddr : undefined);
            const staticAddress = this.#subnets.staticAddress(subnet, request, leaseKey);

            if (this.ignoreUnknownClient(subnet, request, staticAddress)) {
                return;
            }

            const address = subnet.leases.select(leaseKey, requestedAddress, request.chaddr, staticAddress);

            subnet.leases.bind(leaseKey, address, Number(this.config('leaseTime', request)), ownServer);
            this.sendAck(request);
        } catch (error) {
            if (error instanceof PoolExhaustedError) {
                this.handlePoolExhaustion(error, request);
                this.sendNak(request, error.message);

                return;
            }
            this.reportError(asError(error), request);
        }
    }

    public sendAck(request: DhcpPacket, address?: string, customOptions?: DhcpOptions): void;
    public sendAck(request: DhcpPacket, response?: AckResponseOptions): void;
    public sendAck(request: DhcpPacket, addressOrResponse?: string | AckResponseOptions, customOptions?: DhcpOptions): void {

        const address = typeof addressOrResponse === 'string' ? addressOrResponse : addressOrResponse?.address;
        const explicitOptions = typeof addressOrResponse === 'string' ? customOptions : addressOrResponse?.options;
        const subnet = this.#subnets.runtime(request);
        const leaseAddress = address ?? subnet.leases.get(this.leaseKey(request, subnet))?.address;

        if (!leaseAddress) {
            this.reportError(new ProtocolError(`Cannot acknowledge ${request.chaddr} without an address`), request);

            return;
        }

        const responseOptions = {
            ...this.getOptions({ 53: DHCPACK }, REQUIRED_RESPONSE_OPTIONS, this.numberListOption(request, 55), request),
            ...this.resolveAckOptions(request),
            ...explicitOptions,
        };
        const response = this.createResponse(request, leaseAddress, DHCPACK, responseOptions);

        this.emitState('ACK', response);
        this._send(this.responseHost(request), response, () => {

            this.emit('bound', this.#subnets.snapshot());
        });
    }

    public sendNak(request: DhcpPacket, message?: string): void {

        const initial: DhcpOptions = { 53: DHCPNAK };

        if (message) {
            initial[56] = message;
        }

        const response = this.createResponse(request, INADDR_ANY, DHCPNAK, this.getOptions(initial, [54], undefined, request));

        response.ciaddr = INADDR_ANY;
        response.siaddr = INADDR_ANY;
        this.emitState('NAK', response);
        this._send(request.giaddr !== INADDR_ANY ? request.giaddr : INADDR_BROADCAST, response);
    }

    public sendForceRenew(clientMac: string, subnetId?: string): boolean {

        const assignments = this.#leaseKeysByMac.get(normalizeMac(clientMac));

        if (!assignments) {
            return false;
        }

        const assignment = subnetId
            ? assignments.has(subnetId) ? [subnetId, assignments.get(subnetId)] as const : undefined
            : assignments.size === 1 ? [...assignments.entries()][0] : undefined;

        if (!assignment?.[1]) {
            return false;
        }

        const subnet = this.#subnets.byId(assignment[0]);
        const lease = subnet?.leases.get(assignment[1]);

        if (!lease?.address || lease.state !== 'BOUND') {
            return false;
        }

        const packet: DhcpPacket = {
            op: BOOTREPLY,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid: Math.floor(Math.random() * 0x100000000),
            secs: 0,
            flags: 0,
            ciaddr: INADDR_ANY,
            yiaddr: INADDR_ANY,
            siaddr: INADDR_ANY,
            giaddr: INADDR_ANY,
            chaddr: clientMac,
            sname: '',
            file: '',
            options: { 53: DHCPFORCERENEW },
        };

        this.logger.info('Requesting immediate DHCP lease renewal', {
            client: clientMac,
            address: lease.address,
        });
        this.emitState('FORCERENEW', packet);
        this._send(lease.address, packet);

        return true;
    }

    public handleRelease(request: DhcpPacket): void {

        const subnet = this.#subnets.runtime(request);
        const lease = subnet.leases.release(this.leaseKey(request, subnet));

        this.logger.info('DHCP lease released', {
            client: request.chaddr,
            address: lease?.address,
        });
        this.emit('released', lease, request);
        this.emitState('RELEASE', request);
    }

    public handleDecline(request: DhcpPacket): void {

        const subnet = this.#subnets.runtime(request);
        const lease = subnet.leases.decline(this.leaseKey(request, subnet), this.stringOption(request, 50));

        this.logger.warn('DHCP address declined by client', {
            client: request.chaddr,
            address: lease.address,
        });
        this.emit('declined', lease, request);
        this.emitState('DECLINE', request);
    }

    public handleInform(request: DhcpPacket): void {

        this.emitState('INFORM', request);
        if (request.ciaddr === INADDR_ANY) {
            this.reportError(new ProtocolError('DHCPINFORM requires a non-zero ciaddr'), request);

            return;
        }

        const response = this.createResponse(
            request,
            INADDR_ANY,
            DHCPACK,
            this.getOptions({ 53: DHCPACK }, [1, 3, 54, 6], this.numberListOption(request, 55), request),
        );

        this.emitState('ACK', response);
        this._send(request.ciaddr, response);
    }

    public listen(port?: number | null, host?: string, callback?: () => void): void;
    public listen(options?: ListenOptions | null, callback?: () => void): void;
    public listen(portOrOptions: number | ListenOptions | null = SERVER_PORT, hostOrCallback: string | (() => void) = INADDR_ANY, callback?: () => void): void {

        if (this.#socketState !== 'idle') {
            throw new Error(`Cannot listen while DHCP server socket is ${this.#socketState}`);
        }

        const options = portOrOptions && typeof portOrOptions === 'object' ? portOrOptions : undefined;
        const port = typeof portOrOptions === 'number' ? portOrOptions : (options?.port ?? SERVER_PORT);
        const requestedHost = typeof portOrOptions === 'number' || portOrOptions === null
            ? (typeof hostOrCallback === 'string' ? hostOrCallback : INADDR_ANY)
            : (options?.host ?? INADDR_ANY);
        const receiveBroadcast = options?.receiveBroadcast ?? true;
        const bindHost = receiveBroadcast ? INADDR_ANY : requestedHost;
        const done = typeof hostOrCallback === 'function' ? hostOrCallback : callback;

        this.#socketState = 'binding';
        try {
            this.#socket.bind(port, bindHost, () => {

                this.#socket.setBroadcast(true);
                if (receiveBroadcast && requestedHost !== INADDR_ANY) {
                    this.logger.debug('Binding DHCP socket to all interfaces to receive limited broadcasts', {
                        requestedHost,
                        bindHost,
                    });
                }
                done?.();
            });
        } catch (error) {
            this.#socketState = 'idle';
            throw error;
        }
    }

    public close(callback?: () => void): void {

        if (this.#socketState === 'closing') {
            if (callback) {
                this.#socket.once('close', callback);
            }

            return;
        }

        if (this.#socketState === 'idle' || this.#socketState === 'closed') {
            if (callback) {
                queueMicrotask(callback);
            }

            return;
        }

        this.#socketState = 'closing';

        try {
            this.#socket.close(callback);
        } catch (error) {
            this.#socketState = 'closed';
            if ((error as NodeJS.ErrnoException).code !== 'ERR_SOCKET_DGRAM_NOT_RUNNING') {
                throw error;
            }
            if (callback) {
                queueMicrotask(callback);
            }
        }
    }

    public _send(host: string, packet: DhcpPacket, callback?: () => void): boolean {

        let buffer: Buffer;

        try {
            const formatPacket = () => format(packet, this.maximumResponseSize(packet), this.#optionRegistry).toBuffer();

            buffer = this.#authenticator?.signResponse(packet, formatPacket) ?? formatPacket();
        } catch (error) {
            this.reportError(asError(error), packet);

            return false;
        }

        const port = packet.giaddr !== INADDR_ANY ? SERVER_PORT : CLIENT_PORT;

        try {
            this.#socket.send(buffer, port, host, (error, bytes) => {

                if (error) {
                    this.reportError(error, packet);
                } else {
                    this.logger.debug('DHCP packet sent', {
                        bytes,
                        host,
                        port,
                        type: packet.options[53],
                        client: packet.chaddr,
                    });
                    callback?.();
                }
            });

            return true;
        } catch (error) {
            this.reportError(asError(error), packet);
            return false;
        }
    }

    private handleBuffer(buffer: Buffer, remote: RemoteInfo): void {

        let request: DhcpPacket;

        try {
            request = parse(buffer, this.#optionRegistry);
            if (request.op !== BOOTREQUEST) {
                throw new ProtocolError('Expected a BOOTREQUEST packet');
            }
            if (!request.options[53]) {
                throw new ProtocolError('DHCP packet has no message type');
            }
            this.decoratePacket(request);
            if (this.#authenticator) {
                const authentication = this.#authenticator.authenticate(request, buffer);

                if (!authentication.accepted) {
                    this.logger.warn('Rejected DHCP authentication', {
                        client: request.chaddr,
                        reason: authentication.reason,
                    });
                    this.emit('authenticationFailed', authentication.reason, request, remote);

                    return;
                }
                if (authentication.authentication) {
                    request.authentication = authentication.authentication;
                    request.authenticationRaw = request.options[90] as readonly number[];
                }
            }
        } catch (error) {
            this.reportError(asError(error), { remote });

            return;
        }
        this.logger.debug('DHCP packet received', {
            bytes: buffer.length,
            remote: remote.address,
            type: request.options[53],
            client: request.chaddr,
        });
        this.emit('message', request);
        if (this.#listenOnly) {
            return;
        }
        switch (request.options[53]) {
            case DHCPDISCOVER:
                this.handleDiscover(request);
                break;
            case DHCPREQUEST:
                this.handleRequest(request);
                break;
            case DHCPDECLINE:
                this.handleDecline(request);
                break;
            case DHCPRELEASE:
                this.handleRelease(request);
                break;
            case DHCPINFORM:
                this.handleInform(request);
                break;
            default:
                this.logger.debug('Ignoring unsupported client DHCP message', { type: request.options[53] });
        }
    }

    private getOptions(initial: DhcpOptions, required: readonly number[], requested: readonly number[] | undefined, packet: DhcpPacket): DhcpOptions {

        const result = { ...initial };
        const forcedValue = this.#subnets.resolve('forceOptions', packet, this);
        const forced = (Array.isArray(forcedValue) ? forcedValue : [])
            .map((key) => this.#configOptions[key])
            .filter((id): id is number => id !== undefined && id <= 254 && this.#optionRegistry[id]?.type !== undefined);

        for (const id of new Set([...required, ...(requested ?? []), ...forced])) {
            if (result[id] !== undefined) {
                continue;
            }

            const definition = this.#optionRegistry[id];

            if (!definition?.config) {
                if (required.includes(id)) {
                    throw new ConfigurationError(`Unknown required DHCP option: ${id}`);
                }
                continue;
            }
            try {
                const value = this.config(definition.config, packet);

                if (isOptionValue(value) && isMeaningful(value)) {
                    result[id] = value;
                } else if (required.includes(id)) {
                    throw new ConfigurationError(`Required option ${definition.config} has no value`);
                }
            } catch (error) {
                if (required.includes(id)) {
                    throw error;
                }
                this.logger.debug('Skipping unset requested DHCP option', {
                    id,
                    option: definition.config,
                });
            }
        }

        return result;
    }

    private ignoreUnknownClient(subnet: ServerSubnetRuntime, request: DhcpPacket, staticAddress?: string): boolean {

        const policy = subnet.config.allocationPolicy ?? 'dynamic';

        if (policy !== 'dynamic' && policy !== 'static-only') {
            throw new ConfigurationError(`Invalid allocationPolicy for subnet ${subnet.id}: ${String(policy)}`);
        }
        if (policy === 'dynamic' || staticAddress !== undefined) {
            return false;
        }

        this.logger.info('Ignoring client without a static DHCP binding', {
            client: request.chaddr,
            subnet: subnet.id,
        });
        this.emit('clientIgnored', request, subnet.id, 'static-only');

        return true;
    }

    private selectAndOfferAddress(
        request: DhcpPacket,
        subnet: ServerSubnetRuntime,
        leaseKey: string,
        staticAddress?: string,
    ): void {

        const existingAddress = subnet.leases.get(leaseKey)?.address;
        const address = subnet.leases.select(
            leaseKey,
            this.stringOption(request, 50),
            request.chaddr,
            staticAddress,
        );
        const probe = this.addressProbe(subnet);

        if (!probe || request.giaddr !== INADDR_ANY || existingAddress === address) {
            this.commitOffer(request, subnet, leaseKey, address);

            return;
        }

        const timeoutMs = this.positiveConfigNumber(subnet, 'addressProbeTimeout', 250);
        const result = probe.probe(address, {
            packet: request,
            subnetId: subnet.id,
            timeoutMs,
        });

        if (isPromise(result)) {
            void result
                .then((status) => this.handleProbeResult(status, request, subnet, leaseKey, address, staticAddress))
                .catch((error) => {

                    this.logger.warn('Address probe failed; offering address without a conclusive result', {
                        address,
                        error: asError(error).message,
                    });
                    this.emit('addressProbeInconclusive', address, request, error);
                    this.commitOffer(request, subnet, leaseKey, address);
                });

            return;
        }

        this.handleProbeResult(result, request, subnet, leaseKey, address, staticAddress);
    }

    private handleProbeResult(
        result: AddressProbeResult,
        request: DhcpPacket,
        subnet: ServerSubnetRuntime,
        leaseKey: string,
        address: string,
        staticAddress?: string,
    ): void {

        if (result === 'in-use') {
            const holdTime = this.positiveConfigNumber(subnet, 'addressConflictHoldTime', 600);

            subnet.leases.quarantine(address, holdTime);
            this.logger.warn('Selected DHCP address is already in use', {
                address,
                client: request.chaddr,
                subnet: subnet.id,
            });
            this.emit('addressConflict', address, request, subnet.id);

            if (staticAddress === address) {
                subnet.leases.decline(leaseKey, address);

                return;
            }

            try {
                this.selectAndOfferAddress(request, subnet, leaseKey);
            } catch (error) {
                this.handleDiscoverError(error, request);
            }

            return;
        }

        if (result === 'unknown') {
            this.logger.warn('Address probe was inconclusive; offering selected address', {
                address,
                client: request.chaddr,
            });
            this.emit('addressProbeInconclusive', address, request);
        }

        this.commitOffer(request, subnet, leaseKey, address);
    }

    private commitOffer(request: DhcpPacket, subnet: ServerSubnetRuntime, leaseKey: string, address: string): void {

        subnet.leases.offer(
            leaseKey,
            address,
            Number(this.config('leaseTime', request)),
            String(this.config('server', request)),
        );
        this.sendOffer(request);
    }

    private addressProbe(subnet: ServerSubnetRuntime): AddressProbe | undefined {

        const configured = subnet.config.addressProbe;

        if (configured === undefined || configured === false) {
            return undefined;
        }

        if (configured === true) {
            return this.#systemAddressProbe;
        }

        if (typeof configured === 'object' && typeof configured.probe === 'function') {
            return configured;
        }

        throw new ConfigurationError(`Invalid addressProbe configuration for subnet ${subnet.id}`);
    }

    private positiveConfigNumber(subnet: ServerSubnetRuntime, key: string, fallback: number): number {

        const value = subnet.config[key] ?? fallback;

        if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
            throw new ConfigurationError(`${key} must be a positive number`);
        }

        return value;
    }

    private maximumResponseSize(packet: DhcpPacket): number {

        const associated = this.#responseMaximumSizes.get(packet);

        if (associated !== undefined) {
            return associated;
        }

        const configured = Number(this.config('maxMessageSize', packet));

        if (!Number.isInteger(configured) || configured < DEFAULT_DHCP_MESSAGE_SIZE || configured > 65507) {
            throw new ConfigurationError(`maxMessageSize must be between ${DEFAULT_DHCP_MESSAGE_SIZE} and 65507 bytes`);
        }

        const requested = packet.options[57];

        return typeof requested === 'number' && requested >= DEFAULT_DHCP_MESSAGE_SIZE
            ? Math.min(configured, requested)
            : Math.min(configured, DEFAULT_DHCP_MESSAGE_SIZE);
    }

    private handleDiscoverError(error: unknown, request: DhcpPacket): void {

        if (error instanceof PoolExhaustedError) {
            this.handlePoolExhaustion(error, request);

            return;
        }

        this.reportError(asError(error), request);
    }

    private resolveAckOptions(request: DhcpPacket): DhcpOptions {

        const configured = this.#subnets.runtime(request).config.ackOptions;

        if (configured === undefined) {
            return {};
        }

        const value = typeof configured === 'function' ? configured.call(this, request) : configured;

        if (!value || typeof value !== 'object' || Array.isArray(value)) {
            throw new ConfigurationError('ackOptions must resolve to a DHCP options object');
        }

        return value;
    }

    private createResponse(request: DhcpPacket, address: string, type: number, responseOptions: DhcpOptions): DhcpPacket {

        const relayAgentInformation = request.options[82];

        if (relayAgentInformation instanceof Uint8Array || Array.isArray(relayAgentInformation)) {
            responseOptions[82] = relayAgentInformation;
        }

        const clientIdentifier = request.options[61];

        if (clientIdentifier !== undefined) {
            responseOptions[61] = clientIdentifier;
        }

        const response: DhcpPacket = {
            op: BOOTREPLY,
            htype: request.htype,
            hlen: request.hlen,
            hops: 0,
            xid: request.xid,
            secs: 0,
            flags: request.flags,
            ciaddr: request.ciaddr,
            yiaddr: address,
            siaddr: String(this.config('server', request)),
            giaddr: request.giaddr,
            chaddr: request.chaddr,
            sname: '',
            file: '',
            options: {
                ...responseOptions,
                53: type as typeof DHCPACK,
            },
        };

        this.#subnets.associate(response, this.#subnets.runtime(request));
        this.#responseMaximumSizes.set(response, this.maximumResponseSize(request));
        this.#authenticator?.prepareResponse(response, request);

        return response;
    }

    private decoratePacket(packet: DhcpPacket): void {

        const target = packet as DhcpPacket & Record<string, unknown>;

        for (const [id, value] of Object.entries(packet.options)) {
            const attribute = this.#optionRegistry[Number(id)]?.attr;

            if (attribute) {
                target[attribute] = value;
            }
        }

        const relayAgentRaw = packet.options[82];

        if (relayAgentRaw instanceof Uint8Array || (Array.isArray(relayAgentRaw) && relayAgentRaw.every((value) => typeof value === 'number'))) {
            packet.relayAgentInformation = decodeRelayAgentInformation(relayAgentRaw as Uint8Array | readonly number[]);
        }
    }

    private responseHost(request: DhcpPacket): string {

        if (request.giaddr !== INADDR_ANY) {
            return request.giaddr;
        }
        if (request.ciaddr !== INADDR_ANY) {
            return request.ciaddr;
        }

        return INADDR_BROADCAST;
    }

    private leaseKey(request: DhcpPacket, subnet: ServerSubnetRuntime): string {

        const clientId = this.stringOption(request, 61);
        const identity = clientId === undefined
            ? normalizeMac(request.chaddr)
            : `client-id:${Buffer.from(clientId).toString('base64url')}`;
        const key = request.giaddr === INADDR_ANY ? identity : `relay:${request.giaddr}:${identity}`;
        const mac = normalizeMac(request.chaddr);
        const assignments = this.#leaseKeysByMac.get(mac) ?? new Map<string, string>();

        assignments.set(subnet.id, key);
        this.#leaseKeysByMac.set(mac, assignments);

        return key;
    }

    private emitState(state: string, packet: DhcpPacket): void {

        this.emit('stage', state, packet);
        this.emit('state', state, packet);
    }

    private handlePoolExhaustion(error: PoolExhaustedError, request: DhcpPacket): void {

        this.logger.warn('DHCP address pool exhausted', {
            client: request.chaddr,
            firstAddress: error.firstAddress,
            lastAddress: error.lastAddress,
        });
        this.emit('poolExhausted', error, request);
        this.reportError(error, request);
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

    private stringOption(packet: DhcpPacket, id: number): string | undefined {

        const value = packet.options[id];

        return typeof value === 'string' ? value : undefined;
    }

    private numberListOption(packet: DhcpPacket, id: number): readonly number[] | undefined {

        const value = packet.options[id];

        return Array.isArray(value) && value.every((item) => typeof item === 'number') ? value as readonly number[] : undefined;
    }
}

function isMeaningful(value: OptionValue): boolean {

    return value !== false && value !== '' && (!Array.isArray(value) || value.length > 0);
}

function isOptionValue(value: ConfigValue): value is OptionValue {

    return typeof value !== 'object' || Array.isArray(value) || value instanceof Uint8Array;
}

function asError(value: unknown): Error {

    return value instanceof Error ? value : new Error(String(value));
}

function isPromise<T>(value: T | Promise<T>): value is Promise<T> {

    return typeof (value as Promise<T>)?.then === 'function';
}
