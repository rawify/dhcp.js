import { ConfigurationError } from './errors.js';
import { LeaseManager, normalizeMac } from './lease-manager.js';
import type { OptionRegistry } from './options.js';
import { relayAgentIdentifierBytes, relayAgentIdentifierEquals } from './relay-agent.js';
import {
    broadcastFromIpCIDR, CIDRFromNetmask, formatIp, netmaskFromRange, parseIp,
} from './tools.js';
import type {
    ConfigResolver, DhcpPacket, Lease, RelayBindingContext, ServerConfig, ServerSubnetConfig,
} from './types.js';

export interface ServerSubnetRuntime {
    readonly id: string;
    readonly config: ServerSubnetConfig;
    readonly leases: LeaseManager;
    readonly staticResolver?: (packet?: DhcpPacket) => Record<string, string>;
}

export class ServerSubnetRegistry {

    readonly #optionRegistry: OptionRegistry;
    readonly #configOptions: Readonly<Record<string, number>>;
    readonly #context: object;
    readonly #runtimes: readonly ServerSubnetRuntime[];
    readonly #packetSubnets = new WeakMap<DhcpPacket, ServerSubnetRuntime>();

    public constructor(
        config: ServerConfig,
        optionRegistry: OptionRegistry,
        configOptions: Readonly<Record<string, number>>,
        context: object,
    ) {

        this.#optionRegistry = optionRegistry;
        this.#configOptions = configOptions;
        this.#context = context;

        const configuredSubnets = config.subnets?.length
            ? config.subnets
            : config.range
                ? [{
                    ...config,
                    range: config.range,
                } as ServerSubnetConfig]
                : [];

        if (configuredSubnets.length === 0) {
            throw new ConfigurationError('A DHCP range or at least one subnet is required');
        }

        const ids = new Set<string>();

        this.#runtimes = configuredSubnets.map((subnet, index) => {

            const id = subnet.id ?? (configuredSubnets.length === 1 ? 'default' : `subnet-${index + 1}`);

            if (ids.has(id)) {
                throw new ConfigurationError(`Duplicate DHCP subnet id: ${id}`);
            }
            ids.add(id);

            const merged = {
                ...config,
                ...subnet,
                id,
                range: subnet.range,
            } as ServerSubnetConfig;

            delete merged.subnets;

            const staticValue = merged.static;
            const staticBindings = typeof staticValue === 'function' ? (merged.staticReservations ?? {}) : (staticValue ?? {});

            if (!staticBindings || typeof staticBindings !== 'object' || Array.isArray(staticBindings)) {
                throw new ConfigurationError(`Static bindings for subnet ${id} must be an object`);
            }

            const staticResolver = typeof staticValue === 'function' ? staticValue.bind(context) : undefined;

            merged.static = Object.freeze({ ...staticBindings });

            if (merged.allocationPolicy !== undefined && merged.allocationPolicy !== 'dynamic' && merged.allocationPolicy !== 'static-only') {
                throw new ConfigurationError(`Invalid allocationPolicy for subnet ${id}: ${String(merged.allocationPolicy)}`);
            }

            const serverAddress = String(this.resolveFromConfig(merged, 'server', undefined, context) ?? subnet.range[0]);
            const leases = new LeaseManager({
                range: subnet.range,
                staticBindings: merged.static,
                serverAddress,
                random: Boolean(this.resolveFromConfig(merged, 'randomIP', undefined, context) ?? true),
            });

            merged.relayReservations?.forEach((address, reservationIndex) => {

                leases.reserveStaticAddress(`relay:${id}:reservation:${reservationIndex}`, address);
            });

            if (Array.isArray(merged.relayBindings)) {
                merged.relayBindings.forEach((binding, bindingIndex) => {

                    if (!binding.circuitId && !binding.remoteId) {
                        throw new ConfigurationError('A declarative Relay Agent binding requires a circuitId or remoteId');
                    }
                    if (binding.giaddr === '0.0.0.0') {
                        throw new ConfigurationError('A declarative Relay Agent binding requires a non-zero giaddr');
                    }
                    parseIp(binding.giaddr);
                    if (binding.circuitId) {
                        relayAgentIdentifierBytes(binding.circuitId);
                    }
                    if (binding.remoteId) {
                        relayAgentIdentifierBytes(binding.remoteId);
                    }
                    leases.reserveStaticAddress(`relay:${id}:binding:${bindingIndex}`, binding.address);
                });
            }

            return Object.freeze({
                id,
                config: Object.freeze(merged),
                ...(staticResolver ? { staticResolver } : {}),
                leases,
            });
        });
    }

    public get size(): number {

        return this.#runtimes.length;
    }

    public get defaultRuntime(): ServerSubnetRuntime {

        return this.#runtimes[0] as ServerSubnetRuntime;
    }

    public runtime(packet?: DhcpPacket): ServerSubnetRuntime {

        if (!packet) {
            if (this.#runtimes.length !== 1) {
                throw new ConfigurationError('A packet is required to select one of multiple DHCP subnets');
            }

            return this.defaultRuntime;
        }

        const cached = this.#packetSubnets.get(packet);

        if (cached) {
            return cached;
        }

        const customMatches = this.#runtimes.filter(({ config }) => config.match?.(packet) === true);

        if (customMatches.length > 1) {
            throw new ConfigurationError('Multiple DHCP subnet match callbacks accepted the packet');
        }
        if (customMatches.length === 1) {
            return this.associate(packet, customMatches[0] as ServerSubnetRuntime);
        }

        const candidates = [packet.options[118], packet.giaddr, packet.options[50], packet.ciaddr, packet.yiaddr]
            .filter((value): value is string => typeof value === 'string' && value !== '0.0.0.0');

        for (const address of candidates) {
            const matches = this.#runtimes.filter((runtime) => this.contains(runtime, address, packet, this.#context));

            if (matches.length === 1) {
                return this.associate(packet, matches[0] as ServerSubnetRuntime);
            }
            if (matches.length > 1) {
                throw new ConfigurationError(`Address ${address} matches multiple DHCP subnets`);
            }
        }
        if (this.#runtimes.length === 1) {
            return this.associate(packet, this.defaultRuntime);
        }
        throw new ConfigurationError('Unable to select a DHCP subnet; configure giaddr, subnet selection, requested address, ciaddr, or a match callback');
    }

    public associate(packet: DhcpPacket, runtime: ServerSubnetRuntime): ServerSubnetRuntime {

        this.#packetSubnets.set(packet, runtime);

        return runtime;
    }

    public resolve(key: string, packet: DhcpPacket | undefined, context: object): unknown {

        return this.resolveFromConfig(this.runtime(packet).config, key, packet, context);
    }

    public snapshot(): Record<string, Lease> {

        if (this.#runtimes.length === 1) {
            return this.defaultRuntime.leases.snapshot();
        }

        return Object.fromEntries(this.#runtimes.flatMap(({ id, leases }) => Object.entries(leases.snapshot()).map(([key, lease]) => [`${id}:${key}`, lease])));
    }

    public combinedLeases(): ReadonlyMap<string, Lease> {

        return new Map(Object.entries(this.snapshot()));
    }

    public byId(id: string): ServerSubnetRuntime | undefined {

        return this.#runtimes.find((runtime) => runtime.id === id);
    }

    public staticAddress(runtime: ServerSubnetRuntime, packet: DhcpPacket, clientKey?: string): string | undefined {

        const bindings = runtime.staticResolver?.(packet) ?? runtime.config.static ?? {};

        if (!bindings || typeof bindings !== 'object' || Array.isArray(bindings)) {
            throw new ConfigurationError(`Static bindings for subnet ${runtime.id} must resolve to an object`);
        }
        runtime.leases.reserveStaticBindings(bindings);

        const normalized = normalizeMac(packet.chaddr);
        const macAddress = Object.entries(bindings).find(([mac]) => normalizeMac(mac) === normalized)?.[1];
        const relayAddress = this.relayAddress(runtime, packet);

        if (macAddress && relayAddress && macAddress !== relayAddress) {
            throw new ConfigurationError(`MAC and Relay Agent bindings disagree for ${packet.chaddr}`);
        }
        if (
            relayAddress
            && !macAddress
            && typeof runtime.config.relayBindings === 'function'
            && !runtime.config.relayReservations?.includes(relayAddress)
        ) {
            if (!clientKey) {
                throw new ConfigurationError('A client key is required to reserve a Relay Agent binding');
            }
            runtime.leases.reserveStaticAddress(clientKey, relayAddress);
        }

        return macAddress ?? relayAddress;
    }

    private relayAddress(runtime: ServerSubnetRuntime, packet: DhcpPacket): string | undefined {

        const bindings = runtime.config.relayBindings;

        if (bindings === undefined) {
            return undefined;
        }

        const information = packet.relayAgentInformation;
        const context: RelayBindingContext = {
            packet,
            subnetId: runtime.id,
            giaddr: packet.giaddr,
            ...(information?.circuitId ? { circuitId: information.circuitId } : {}),
            ...(information?.remoteId ? { remoteId: information.remoteId } : {}),
        };

        if (typeof bindings === 'function') {
            return bindings.call(this.#context, context);
        }

        const matches = bindings.filter((binding) => {

            if (!binding.circuitId && !binding.remoteId) {
                throw new ConfigurationError('A declarative Relay Agent binding requires a circuitId or remoteId');
            }

            return binding.giaddr === packet.giaddr
                && relayAgentIdentifierEquals(information?.circuitId, binding.circuitId)
                && relayAgentIdentifierEquals(information?.remoteId, binding.remoteId);
        });

        if (matches.length > 1) {
            throw new ConfigurationError(`Multiple Relay Agent bindings match subnet ${runtime.id}`);
        }

        return matches[0]?.address;
    }

    private contains(runtime: ServerSubnetRuntime, address: string, packet: DhcpPacket, context: object): boolean {

        const mask = String(this.resolveFromConfig(runtime.config, 'netmask', packet, context));
        const cidr = CIDRFromNetmask(mask);
        const network = parseIp(runtime.config.range[0]) & (cidr === 0 ? 0 : (0xffffffff << (32 - cidr)) >>> 0);

        return (parseIp(address) & (cidr === 0 ? 0 : (0xffffffff << (32 - cidr)) >>> 0)) === network;
    }

    private resolveFromConfig(config: ServerSubnetConfig, key: string, packet: DhcpPacket | undefined, context: object): unknown {

        let value = config[key];

        if (typeof value === 'function') {
            value = (value as ConfigResolver).call(context, packet);
        }
        if (value !== undefined) {
            return value;
        }

        const range = config.range;

        switch (key) {
            case 'range':
                return range;
            case 'static':
                return {};
            case 'randomIP':
                return true;
            case 'server':
                return range[0];
            case 'netmask':
                return formatIp(netmaskFromRange(range[0], range[1]));
            case 'router':
                return range[0];
            case 'broadcast':
            {
                const netmask = String(this.resolveFromConfig(config, 'netmask', packet, context));

                return formatIp(broadcastFromIpCIDR(range[0], CIDRFromNetmask(netmask)));
            }
            default:
                return this.#optionRegistry[this.#configOptions[key] ?? -1]?.default;
        }
    }
}
