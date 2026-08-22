import { DEFAULT_DHCP_MESSAGE_SIZE } from './constants.js';
import { options, type OptionRegistry, type OptionType } from './options.js';
import type { DhcpOptions, OptionValue } from './types.js';

export class SequentialBuffer {

    public data: Buffer;
    public readOffset = 0;
    public writeOffset = 0;

    public constructor(buffer?: Buffer | null, length = DEFAULT_DHCP_MESSAGE_SIZE) {

        this.data = buffer ?? Buffer.alloc(length);
    }

    public get _data(): Buffer {

        return this.data;
    }

    public get _r(): number {

        return this.readOffset;
    }

    public set _r(value: number) {

        this.readOffset = value;
    }

    public get _w(): number {

        return this.writeOffset;
    }

    public set _w(value: number) {

        this.writeOffset = value;
    }

    public addUInt8(value: number): void {

        this.ensureWrite(1);
        this.data.writeUInt8(value, this.advanceWrite(1));
    }

    public getUInt8(): number {

        this.ensureRead(1);

        return this.data.readUInt8(this.advanceRead(1));
    }

    public addInt8(value: number): void {

        this.ensureWrite(1);
        this.data.writeInt8(value, this.advanceWrite(1));
    }

    public getInt8(): number {

        this.ensureRead(1);

        return this.data.readInt8(this.advanceRead(1));
    }

    public addUInt16(value: number): void {

        this.ensureWrite(2);
        this.data.writeUInt16BE(value, this.advanceWrite(2));
    }

    public getUInt16(): number {

        this.ensureRead(2);

        return this.data.readUInt16BE(this.advanceRead(2));
    }

    public addInt16(value: number): void {

        this.ensureWrite(2);
        this.data.writeInt16BE(value, this.advanceWrite(2));
    }

    public getInt16(): number {

        this.ensureRead(2);

        return this.data.readInt16BE(this.advanceRead(2));
    }

    public addUInt32(value: number): void {

        this.ensureWrite(4);
        this.data.writeUInt32BE(value >>> 0, this.advanceWrite(4));
    }

    public getUInt32(): number {

        this.ensureRead(4);

        return this.data.readUInt32BE(this.advanceRead(4));
    }

    public addInt32(value: number): void {

        this.ensureWrite(4);
        this.data.writeInt32BE(value, this.advanceWrite(4));
    }

    public getInt32(): number {

        this.ensureRead(4);

        return this.data.readInt32BE(this.advanceRead(4));
    }

    public addUTF8(value: string, fixedLength?: number): void {

        this.addString(value, 'utf8', fixedLength);
    }

    public getUTF8(length: number): string {

        return this.getString(length, 'utf8');
    }

    public addASCII(value: string, fixedLength?: number): void {

        this.addString(value, 'ascii', fixedLength);
    }

    public getASCII(length: number): string {

        return this.getString(length, 'ascii');
    }

    public addIP(address: string): void {

        const octets = address.split('.');

        if (octets.length !== 4) {
            throw new TypeError(`Invalid IPv4 address: ${address}`);
        }
        for (const octet of octets) {
            if (!/^\d{1,3}$/.test(octet) || Number(octet) > 255) {
                throw new TypeError(`Invalid IPv4 address: ${address}`);
            }
            this.addUInt8(Number(octet));
        }
    }

    public getIP(): string {

        return [this.getUInt8(), this.getUInt8(), this.getUInt8(), this.getUInt8()].join('.');
    }

    public addIPs(addresses: string | readonly string[]): void {

        for (const address of typeof addresses === 'string' ? [addresses] : addresses) {
            this.addIP(address);
        }
    }

    public getIPs(length: number): string[] {

        if (length % 4 !== 0) {
            throw new RangeError('An IP list option must be divisible by four bytes');
        }

        return Array.from({ length: length / 4 }, () => this.getIP());
    }

    public addMac(address: string): void {

        const octets = address.split(/[:-]/);

        if (octets.length !== 6) {
            throw new TypeError(`Invalid MAC address: ${address}`);
        }
        for (const octet of octets) {
            if (!/^[0-9a-f]{1,2}$/i.test(octet)) {
                throw new TypeError(`Invalid MAC address: ${address}`);
            }
            this.addUInt8(Number.parseInt(octet, 16));
        }
        this.ensureWrite(10);
        this.data.fill(0, this.writeOffset, this.writeOffset + 10);
        this.writeOffset += 10;
    }

    public getMAC(hardwareType: number, hardwareLength: number): string {

        if (hardwareType !== 1 || hardwareLength !== 6) {
            throw new TypeError(`Unsupported hardware address (length=${hardwareLength}, type=${hardwareType})`);
        }
        this.ensureRead(16);

        const result = [...this.data.subarray(this.readOffset, this.readOffset + 6)]
            .map((value) => value.toString(16).padStart(2, '0').toUpperCase())
            .join('-');

        this.readOffset += 16;

        return result;
    }

    public addBool(): void { }

    public getBool(): boolean {

        return true;
    }

    public addUInt8s(values: number | Uint8Array | readonly number[]): void {

        for (const value of typeof values === 'number' ? [values] : values) {
            this.addUInt8(value);
        }
    }

    public getUInt8s(length: number): number[] {

        return Array.from({ length }, () => this.getUInt8());
    }

    public addUInt16s(values: number | readonly number[]): void {

        for (const value of typeof values === 'number' ? [values] : values) {
            this.addUInt16(value);
        }
    }

    public getUInt16s(length: number): number[] {

        if (length % 2 !== 0) {
            throw new RangeError('A UInt16 list option must have an even byte length');
        }

        return Array.from({ length: length / 2 }, () => this.getUInt16());
    }

    public addOptions(values: DhcpOptions, registry: OptionRegistry = options): void {

        for (const [rawId, originalValue] of Object.entries(values).sort(([left], [right]) => compareOptionCodes(Number(left), Number(right)))) {
            const id = Number(rawId);

            if (!Number.isInteger(id) || id < 1 || id > 254) {
                throw new RangeError(`Invalid DHCP option code: ${rawId}`);
            }

            const definition = registry[id];
            const encoded = definition?.type
                ? this.encodeOption(definition.type, originalValue)
                : this.encodeUnknownOption(id, originalValue);

            if (encoded === null) {
                continue;
            }
            if (encoded.length > 255) {
                throw new RangeError(`DHCP option ${id} exceeds 255 bytes`);
            }
            if (definition) {
                validateOption(id, encoded, definition);
            }
            this.addUInt8(id);
            this.addUInt8(encoded.length);
            this.ensureWrite(encoded.length);
            encoded.copy(this.data, this.writeOffset);
            this.writeOffset += encoded.length;
        }
    }

    public getOptions(registry: OptionRegistry = options): DhcpOptions {

        const encodedOptions = new Map<number, Buffer[]>();

        while (this.readOffset < this.data.length) {
            const id = this.getUInt8();

            if (id === 255) {
                break;
            }
            if (id === 0) {
                continue;
            }

            const length = this.getUInt8();

            this.ensureRead(length);

            const value = Buffer.from(this.data.subarray(this.readOffset, this.readOffset + length));

            this.readOffset += length;

            const chunks = encodedOptions.get(id) ?? [];

            chunks.push(value);
            encodedOptions.set(id, chunks);
        }

        const result: DhcpOptions = {};

        for (const [id, chunks] of encodedOptions) {
            const value = Buffer.concat(chunks);
            const definition = registry[id];

            if (!definition?.type) {
                result[id] = Uint8Array.from(value);
                continue;
            }
            validateOption(id, value, definition);

            const reader = new SequentialBuffer(value);

            result[id] = reader.readOption(definition.type, value.length);
            if (reader.readOffset !== value.length) {
                throw new Error(`DHCP option ${id} has an invalid length`);
            }
        }

        return result;
    }

    public getHex(length: number): string {

        this.ensureRead(length);

        return this.data.toString('hex', this.advanceRead(length), this.readOffset);
    }

    public toBuffer(): Buffer {

        return this.data.subarray(0, this.writeOffset);
    }

    public seal(): this {

        this.data = this.toBuffer();
        return this;
    }

    private addString(value: string, encoding: BufferEncoding, fixedLength?: number): void {

        const encoded = Buffer.from(value, encoding);

        if (fixedLength === undefined) {
            this.ensureWrite(encoded.length);
            encoded.copy(this.data, this.writeOffset);
            this.writeOffset += encoded.length;

            return;
        }
        this.ensureWrite(fixedLength);
        this.data.fill(0, this.writeOffset, this.writeOffset + fixedLength);
        encoded.copy(this.data, this.writeOffset, 0, fixedLength);
        this.writeOffset += fixedLength;
    }

    private getString(length: number, encoding: BufferEncoding): string {

        this.ensureRead(length);

        const value = this.data.toString(encoding, this.advanceRead(length), this.readOffset);
        const zero = value.indexOf('\0');

        return zero === -1 ? value : value.slice(0, zero);
    }

    private encodeOption(type: OptionType, value: OptionValue): Buffer | null {

        if (type === 'Bool' && value !== true && value !== 1 && !/^true|1$/i.test(String(value))) {
            return null;
        }

        if ((type === 'ASCII' || type === 'UTF8') && String(value).length === 0) {
            return null;
        }

        const buffer = new SequentialBuffer(null, 65535);

        switch (type) {
            case 'UInt8':
                buffer.addUInt8(Number(value));
                break;
            case 'Int8':
                buffer.addInt8(Number(value));
                break;
            case 'UInt16':
                buffer.addUInt16(Number(value));
                break;
            case 'Int16':
                buffer.addInt16(Number(value));
                break;
            case 'UInt32':
                buffer.addUInt32(Number(value));
                break;
            case 'Int32':
                buffer.addInt32(Number(value));
                break;
            case 'IP':
                buffer.addIP(String(value));
                break;
            case 'IPs':
                buffer.addIPs(value as string | readonly string[]);
                break;
            case 'ASCII':
                buffer.addASCII(String(value));
                break;
            case 'UTF8':
                buffer.addUTF8(String(value));
                break;
            case 'Bool':
                buffer.addBool();
                break;
            case 'UInt8s':
                buffer.addUInt8s(value as number | Uint8Array | readonly number[]);
                break;
            case 'UInt16s':
                buffer.addUInt16s(value as number | readonly number[]);
                break;
        }

        return buffer.toBuffer();
    }

    private encodeUnknownOption(id: number, value: OptionValue): Buffer {

        if (!(value instanceof Uint8Array)) {
            throw new TypeError(`Unknown DHCP option ${id} must be encoded as Uint8Array or registered with createOptionRegistry()`);
        }

        return Buffer.from(value);
    }

    private readOption(type: OptionType, length: number): OptionValue {

        switch (type) {

            case 'UInt8':
                if (length !== 1) {
                    break;
                }
                return this.getUInt8();
            case 'Int8':
                if (length !== 1) {
                    break;
                }
                return this.getInt8();
            case 'UInt16':
                if (length !== 2) {
                    break;
                }
                return this.getUInt16();
            case 'Int16':
                if (length !== 2) {
                    break;
                }
                return this.getInt16();
            case 'UInt32':
                if (length !== 4) {
                    break;
                }
                return this.getUInt32();
            case 'Int32':
                if (length !== 4) {
                    break;
                }
                return this.getInt32();
            case 'IP':
                if (length !== 4) {
                    break;
                }
                return this.getIP();
            case 'IPs':
                return this.getIPs(length);
            case 'ASCII':
                return this.getASCII(length);
            case 'UTF8':
                return this.getUTF8(length);
            case 'Bool':
                if (length !== 0) {
                    break;
                }
                return this.getBool();
            case 'UInt8s':
                return this.getUInt8s(length);
            case 'UInt16s':
                return this.getUInt16s(length);
        }
        throw new RangeError(`Invalid ${type} option length: ${length}`);
    }

    private ensureRead(length: number): void {

        if (length < 0 || this.readOffset + length > this.data.length) {
            throw new RangeError('Unexpected end of DHCP packet');
        }
    }

    private ensureWrite(length: number): void {

        if (length < 0 || this.writeOffset + length > this.data.length) {
            throw new RangeError('DHCP packet exceeds its maximum size');
        }
    }

    private advanceRead(length: number): number {

        const offset = this.readOffset;

        this.readOffset += length;

        return offset;
    }

    private advanceWrite(length: number): number {

        const offset = this.writeOffset;

        this.writeOffset += length;

        return offset;
    }
}

function compareOptionCodes(left: number, right: number): number {

    if (left === 82) {
        return right === 82 ? 0 : 1;
    }
    if (right === 82) {
        return -1;
    }
    return left - right;
}

function validateOption(id: number, value: Uint8Array, definition: OptionRegistry[number]): void {

    const length = value.length;
    const constraint = definition.length;

    if (typeof constraint === 'number') {
        if (length !== constraint) {
            throw new RangeError(`DHCP option ${id} must be exactly ${constraint} bytes`);
        }
    } else if (constraint?.min !== undefined && length < constraint.min) {
        throw new RangeError(`DHCP option ${id} must be at least ${constraint.min} bytes`);
    }
    if (typeof constraint === 'object' && constraint.max !== undefined && length > constraint.max) {
        throw new RangeError(`DHCP option ${id} must be at most ${constraint.max} bytes`);
    }
    if (typeof constraint === 'object' && constraint.multipleOf !== undefined && length % constraint.multipleOf !== 0) {
        throw new RangeError(`DHCP option ${id} length must be a multiple of ${constraint.multipleOf}`);
    }
    definition.validate?.(value);
}

export default SequentialBuffer;
