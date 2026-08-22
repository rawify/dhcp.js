export const RELAY_AGENT_CIRCUIT_ID = 1;
export const RELAY_AGENT_REMOTE_ID = 2;

export interface RelayAgentSuboption {
    readonly code: number;
    readonly value: Uint8Array;
}

export interface RelayAgentInformation {
    readonly suboptions: readonly RelayAgentSuboption[];
    readonly circuitId?: Uint8Array;
    readonly remoteId?: Uint8Array;
}

export type RelayAgentIdentifier = Uint8Array | readonly number[] | { readonly hex: string } | { readonly base64: string };

export interface CiscoRemoteId {
    readonly subtype: number;
    readonly value: Uint8Array;
}

export function relayAgentIdentifierBytes(identifier: RelayAgentIdentifier): Uint8Array {

    if (identifier instanceof Uint8Array) {
        return Uint8Array.from(identifier);
    }

    if (Array.isArray(identifier)) {
        return Uint8Array.from(identifier);
    }

    const encoded = identifier as { readonly hex: string } | { readonly base64: string };
    const encoding = 'hex' in encoded ? 'hex' : 'base64';
    const value = 'hex' in encoded ? encoded.hex : encoded.base64;

    if (encoding === 'hex' && (!/^(?:[0-9a-f]{2})+$/i.test(value))) {
        throw new RangeError('Relay Agent identifier hex must contain complete bytes');
    }

    const result = Buffer.from(value, encoding);

    if (result.length === 0 || (encoding === 'base64' && result.toString('base64').replace(/=+$/, '') !== value.replace(/=+$/, ''))) {
        throw new RangeError(`Invalid Relay Agent identifier ${encoding}`);
    }

    return Uint8Array.from(result);
}

export function relayAgentIdentifierEquals(actual: Uint8Array | undefined, expected: RelayAgentIdentifier | undefined): boolean {

    if (expected === undefined) {
        return true;
    }
    if (actual === undefined) {
        return false;
    }

    const bytes = relayAgentIdentifierBytes(expected);

    return actual.length === bytes.length && actual.every((value, index) => value === bytes[index]);
}

export function decodeCiscoRemoteId(input: Uint8Array | readonly number[]): CiscoRemoteId {

    const bytes = Uint8Array.from(input);
    const subtype = bytes[0];
    const length = bytes[1];

    if (subtype === undefined || length === undefined || bytes.length !== length + 2) {
        throw new RangeError('Invalid Cisco Remote-ID envelope');
    }

    return Object.freeze({
        subtype,
        value: bytes.slice(2),
    });
}

export function decodeRelayAgentInformation(input: Uint8Array | readonly number[]): RelayAgentInformation {

    const bytes = Uint8Array.from(input);

    if (bytes.length < 2) {
        throw new RangeError('Relay Agent Information must contain at least one suboption');
    }

    const suboptions: RelayAgentSuboption[] = [];
    let offset = 0;

    while (offset < bytes.length) {
        const code = bytes[offset++];
        const length = bytes[offset++];

        if (code === undefined || length === undefined || offset + length > bytes.length) {
            throw new RangeError('Truncated Relay Agent Information suboption');
        }
        if (code === 0 || code === 255) {
            throw new RangeError(`Invalid Relay Agent suboption code: ${code}`);
        }
        suboptions.push(Object.freeze({
            code,
            value: bytes.slice(offset, offset + length),
        }));
        offset += length;
    }

    const circuitId = suboptions.find(({ code }) => code === RELAY_AGENT_CIRCUIT_ID)?.value;
    const remoteId = suboptions.find(({ code }) => code === RELAY_AGENT_REMOTE_ID)?.value;

    return Object.freeze({
        suboptions: Object.freeze(suboptions),
        ...(circuitId ? { circuitId } : {}),
        ...(remoteId ? { remoteId } : {}),
    });
}

export function encodeRelayAgentInformation(suboptions: readonly RelayAgentSuboption[]): number[] {

    if (suboptions.length === 0) {
        throw new RangeError('Relay Agent Information requires at least one suboption');
    }

    const result: number[] = [];

    for (const { code, value } of suboptions) {
        if (!Number.isInteger(code) || code < 1 || code > 254) {
            throw new RangeError(`Invalid Relay Agent suboption code: ${code}`);
        }
        if (value.length > 255) {
            throw new RangeError(`Relay Agent suboption ${code} exceeds 255 bytes`);
        }
        result.push(code, value.length, ...value);
    }
    if (result.length > 255) {
        throw new RangeError('Relay Agent Information exceeds 255 bytes');
    }

    return result;
}
