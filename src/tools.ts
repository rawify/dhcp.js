import type { IPv4Address } from './types.js';

export function parseIp(address: IPv4Address): number {

    const octets = address.split('.');

    if (octets.length !== 4) {
        throw new TypeError(`Invalid IPv4 address: ${address}`);
    }

    let result = 0;

    for (const octet of octets) {
        if (!/^\d{1,3}$/.test(octet)) {
            throw new TypeError(`Invalid IPv4 address: ${address}`);
        }

        const value = Number(octet);

        if (value > 255) {
            throw new TypeError(`Invalid IPv4 address: ${address}`);
        }
        result = (result * 256 + value) >>> 0;
    }

    return result;
}

export function formatIp(value: number): IPv4Address {

    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
        throw new RangeError(`Invalid IPv4 integer: ${value}`);
    }

    return [24, 16, 8, 0].map((shift) => (value >>> shift) & 0xff).join('.');
}

export function netmaskFromCIDR(cidr: number): number {

    if (!Number.isInteger(cidr) || cidr < 0 || cidr > 32) {
        throw new RangeError(`Invalid CIDR prefix: ${cidr}`);
    }

    return cidr === 0 ? 0 : (0xffffffff << (32 - cidr)) >>> 0;
}

export function netmaskFromIP(address: IPv4Address | number): number {

    const value = typeof address === 'string' ? parseIp(address) : address;
    const first = value >>> 24;

    if (first <= 127) {
        return 0xff000000;
    }
    if (first >= 192) {
        return 0xffffff00;
    }

    return 0xffff0000;
}

export function wildcardFromCIDR(cidr: number): number {

    return (~netmaskFromCIDR(cidr)) >>> 0;
}

export function networkFromIpCIDR(address: IPv4Address | number, cidr: number): number {

    const value = typeof address === 'string' ? parseIp(address) : address;

    return (value & netmaskFromCIDR(cidr)) >>> 0;
}

export function broadcastFromIpCIDR(address: IPv4Address | number, cidr: number): number {

    return (networkFromIpCIDR(address, cidr) | wildcardFromCIDR(cidr)) >>> 0;
}

export function CIDRFromNetmask(netmask: IPv4Address | number): number {

    const value = typeof netmask === 'string' ? parseIp(netmask) : netmask >>> 0;
    const inverse = (~value) >>> 0;

    if ((inverse & (inverse + 1)) !== 0) {
        throw new TypeError(`Invalid netmask: ${typeof netmask === 'string' ? netmask : formatIp(value)}`);
    }

    return 32 - Math.log2(inverse + 1);
}

export function gatewayFromIpCIDR(address: IPv4Address | number, cidr: number): number {

    const value = typeof address === 'string' ? parseIp(address) : address;

    return cidr === 32 ? value : networkFromIpCIDR(value, cidr) + 1;
}

export function netmaskFromRange(firstAddress: IPv4Address | number, lastAddress: IPv4Address | number): number {

    const first = typeof firstAddress === 'string' ? parseIp(firstAddress) : firstAddress;
    const last = typeof lastAddress === 'string' ? parseIp(lastAddress) : lastAddress;

    if (first > last) {
        throw new RangeError('DHCP range start must not be greater than its end');
    }

    const difference = (first ^ last) >>> 0;
    const cidr = difference === 0 ? 32 : Math.clz32(difference);

    return netmaskFromCIDR(cidr);
}

export const tools = {
    parseIp,
    formatIp,
    netmaskFromCIDR,
    netmaskFromIP,
    wildcardFromCIDR,
    networkFromIpCIDR,
    broadcastFromIpCIDR,
    CIDRFromNetmask,
    gatewayFromIpCIDR,
    netmaskFromRange,
};

export default tools;
