import { ConfigurationError, PoolExhaustedError } from './errors.js';
import { formatIp, parseIp } from './tools.js';
import type { IPv4Address, Lease, MacAddress } from './types.js';

export interface LeaseManagerOptions {
    range: readonly [IPv4Address, IPv4Address];
    staticBindings?: Readonly<Record<MacAddress, IPv4Address>>;
    serverAddress?: IPv4Address;
    random?: boolean;
    randomSource?: () => number;
    now?: () => Date;
}

export function normalizeMac(address: MacAddress): MacAddress {

    const octets = address.split(/[:-]/);

    if (octets.length !== 6 || octets.some((octet) => !/^[0-9a-f]{1,2}$/i.test(octet))) {
        throw new TypeError(`Invalid MAC address: ${address}`);
    }

    return octets.map((octet) => octet.padStart(2, '0').toUpperCase()).join('-');
}

function normalizeClientKey(key: string): string {

    return key.startsWith('client-id:') || key.startsWith('relay:') ? key : normalizeMac(key);
}

export function createLease(): Lease {

    return {
        bindTime: null,
        offerTime: null,
        leasePeriod: 86400,
        renewPeriod: 43200,
        rebindPeriod: 75600,
        state: 'INIT',
        server: null,
        address: null,
        options: {},
        tries: 0,
        xid: 1,
    };
}

export class LeaseManager {

    readonly #first: number;
    readonly #last: number;
    readonly #staticBindings: Map<string, IPv4Address>;
    readonly #serverAddress: IPv4Address | undefined;
    readonly #random: boolean;
    readonly #randomSource: () => number;
    readonly #now: () => Date;
    readonly #leases = new Map<MacAddress, Lease>();
    readonly #quarantinedAddresses = new Map<IPv4Address, number>();

    public constructor(options: LeaseManagerOptions) {

        this.#first = parseIp(options.range[0]);
        this.#last = parseIp(options.range[1]);
        if (this.#first > this.#last) {
            throw new RangeError('DHCP range start must not be greater than its end');
        }
        this.#staticBindings = new Map();
        this.#serverAddress = options.serverAddress;
        this.#random = options.random ?? true;
        this.#randomSource = options.randomSource ?? Math.random;
        this.#now = options.now ?? (() => new Date());
        this.reserveStaticBindings(options.staticBindings ?? {});
    }

    public get leases(): ReadonlyMap<MacAddress, Lease> {

        return this.#leases;
    }

    public snapshot(): Record<MacAddress, Lease> {

        return Object.fromEntries(this.#leases);
    }

    public get(macAddress: MacAddress): Lease | undefined {

        return this.#leases.get(normalizeClientKey(macAddress));
    }

    public getOrCreate(macAddress: MacAddress): Lease {

        const mac = normalizeClientKey(macAddress);
        let lease = this.#leases.get(mac);

        if (!lease) {
            lease = createLease();
            this.#leases.set(mac, lease);
        }

        return lease;
    }

    public reserveStaticBindings(bindings: Readonly<Record<MacAddress, IPv4Address>>): void {

        for (const [rawMac, address] of Object.entries(bindings)) {
            this.reserveStaticAddress(normalizeMac(rawMac), address);
        }
    }

    public reserveStaticAddress(clientKey: string, address: IPv4Address): void {

        parseIp(address);

        const key = normalizeClientKey(clientKey);
        const owner = [...this.#staticBindings].find(([boundKey, boundAddress]) => boundAddress === address && boundKey !== key)?.[0];

        if (owner) {
            throw new ConfigurationError(`Static address ${address} is assigned to both ${owner} and ${key}`);
        }
        if (address === this.#serverAddress) {
            throw new ConfigurationError(`Static address ${address} conflicts with the DHCP server address`);
        }
        this.#staticBindings.set(key, address);
    }

    public quarantine(address: IPv4Address, seconds: number): void {

        parseIp(address);

        if (!Number.isFinite(seconds) || seconds <= 0) {
            throw new RangeError('Address conflict hold time must be greater than zero');
        }

        this.#quarantinedAddresses.set(address, this.#now().getTime() + seconds * 1000);
    }

    public select(clientKey: string, requestedAddress?: IPv4Address, hardwareAddress = clientKey, staticAddress?: IPv4Address): IPv4Address {

        const mac = normalizeClientKey(clientKey);

        this.removeExpired();

        const existing = this.#leases.get(mac);

        if (existing?.address && existing.state !== 'RELEASED' && existing.state !== 'EXPIRED') {
            return existing.address;
        }

        const reservedAddress = staticAddress ?? this.#staticBindings.get(normalizeMac(hardwareAddress));

        if (reservedAddress) {
            const owner = [...this.#leases.entries()].find(([key, lease]) => key !== mac && lease.address === reservedAddress && lease.state !== 'RELEASED' && lease.state !== 'EXPIRED');

            if (owner) {
                throw new ConfigurationError(`Static address ${reservedAddress} is already leased to ${owner[0]}`);
            }

            return reservedAddress;
        }

        const unavailable = this.unavailableAddresses(mac);

        if (requestedAddress && this.isInRange(requestedAddress) && !unavailable.has(requestedAddress)) {
            return requestedAddress;
        }

        const available: IPv4Address[] = [];

        for (let value = this.#first; value <= this.#last; value += 1) {
            const address = formatIp(value);

            if (!unavailable.has(address)) {
                available.push(address);
            }
        }
        if (available.length === 0) {
            throw new PoolExhaustedError(formatIp(this.#first), formatIp(this.#last));
        }
        if (!this.#random) {
            return available[0] as IPv4Address;
        }

        const index = Math.min(available.length - 1, Math.floor(this.#randomSource() * available.length));

        return available[index] as IPv4Address;
    }

    public offer(macAddress: MacAddress, address: IPv4Address, leasePeriod: number, server: IPv4Address): Lease {

        const lease = this.getOrCreate(macAddress);

        lease.address = address;
        lease.offerTime = this.#now();
        lease.leasePeriod = leasePeriod;
        lease.server = server;
        lease.state = 'OFFERED';

        return lease;
    }

    public bind(macAddress: MacAddress, address: IPv4Address, leasePeriod: number, server: IPv4Address): Lease {

        const lease = this.getOrCreate(macAddress);

        lease.address = address;
        lease.bindTime = this.#now();
        lease.leasePeriod = leasePeriod;
        lease.server = server;
        lease.state = 'BOUND';

        return lease;
    }

    public release(macAddress: MacAddress): Lease | undefined {

        const lease = this.get(macAddress);

        if (lease) {
            lease.state = 'RELEASED';
            lease.bindTime = null;
            lease.address = null;
        }

        return lease;
    }

    public decline(macAddress: MacAddress, address?: IPv4Address): Lease {

        const lease = this.getOrCreate(macAddress);

        lease.address = address ?? lease.address;
        lease.bindTime = this.#now();
        lease.state = 'DECLINED';

        return lease;
    }

    public removeExpired(): number {

        const now = this.#now().getTime();
        let removed = 0;

        for (const [address, expiresAt] of this.#quarantinedAddresses) {
            if (expiresAt <= now) {
                this.#quarantinedAddresses.delete(address);
            }
        }

        for (const [mac, lease] of this.#leases) {
            const reference = lease.bindTime ?? lease.offerTime;
            const lifetime = lease.state === 'OFFERED' ? Math.min(lease.leasePeriod, 60) : lease.leasePeriod;

            if ((lease.state === 'RELEASED' || lease.state === 'EXPIRED') || (reference && reference.getTime() + lifetime * 1000 <= now)) {
                this.#leases.delete(mac);
                removed += 1;
            }
        }

        return removed;
    }

    private unavailableAddresses(currentMac: MacAddress): Set<IPv4Address> {

        const unavailable = new Set<IPv4Address>([
            ...this.#staticBindings.values(),
            ...this.#quarantinedAddresses.keys(),
        ]);

        if (this.#serverAddress) {
            unavailable.add(this.#serverAddress);
        }
        for (const [mac, lease] of this.#leases) {
            if (mac !== currentMac && lease.address && lease.state !== 'RELEASED' && lease.state !== 'EXPIRED') {
                unavailable.add(lease.address);
            }
        }

        return unavailable;
    }

    private isInRange(address: IPv4Address): boolean {

        const value = parseIp(address);

        return value >= this.#first && value <= this.#last;
    }
}
