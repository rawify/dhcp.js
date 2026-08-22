export type VendorSuboptionValue = Uint8Array | readonly number[];

export function encodeVendorOptions(suboptions: Readonly<Record<number, VendorSuboptionValue>>): number[] {

    const encoded: number[] = [];

    for (const [rawCode, value] of Object.entries(suboptions).sort(([left], [right]) => Number(left) - Number(right))) {
        const code = Number(rawCode);
        const bytes = [...value];

        if (!Number.isInteger(code) || code < 1 || code > 254) {
            throw new RangeError(`Invalid vendor suboption code: ${rawCode}`);
        }
        if (bytes.length > 255) {
            throw new RangeError(`Vendor suboption ${code} exceeds 255 bytes`);
        }
        if (bytes.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) {
            throw new RangeError(`Vendor suboption ${code} contains an invalid byte`);
        }
        encoded.push(code, bytes.length, ...bytes);
    }

    return encoded;
}

export function decodeVendorOptions(data: Uint8Array | readonly number[]): Record<number, Uint8Array> {

    const bytes = [...data];
    const result: Record<number, Uint8Array> = {};

    for (let offset = 0; offset < bytes.length;) {
        const code = bytes[offset++];
        const length = bytes[offset++];

        if (code === undefined || length === undefined || offset + length > bytes.length) {
            throw new RangeError('Truncated vendor-specific option');
        }
        result[code] = Uint8Array.from(bytes.slice(offset, offset + length));
        offset += length;
    }

    return result;
}
