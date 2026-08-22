export class DhcpError extends Error {

    public constructor(message: string, options?: ErrorOptions) {

        super(message, options);
        this.name = new.target.name;
    }
}

export class PoolExhaustedError extends DhcpError {

    public readonly firstAddress: string;
    public readonly lastAddress: string;

    public constructor(firstAddress: string, lastAddress: string) {

        super(`No DHCP addresses are available in ${firstAddress}-${lastAddress}`);
        this.firstAddress = firstAddress;
        this.lastAddress = lastAddress;
    }
}

export class ConfigurationError extends DhcpError {}
export class ProtocolError extends DhcpError {}
