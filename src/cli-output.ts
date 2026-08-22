import { INADDR_ANY } from './constants.js';
import type { DhcpPacket, OptionValue } from './types.js';

const RECEIVED_STATES = new Set(['DISCOVER', 'REQUEST', 'RELEASE', 'DECLINE', 'INFORM']);
const SENT_STATES = new Set(['OFFER', 'ACK', 'NAK', 'FORCERENEW']);

export function formatServerState(state: string, packet: DhcpPacket, activeLeases?: number): string[] {

    const normalizedState = state.toUpperCase();
    const messageType = `DHCP${normalizedState}`;
    const lines: string[] = [];

    if (RECEIVED_STATES.has(normalizedState)) {
        lines.push(`Received ${messageType} from ${packet.chaddr}`);
    } else if (SENT_STATES.has(normalizedState)) {
        lines.push(`Send ${messageType} to ${packet.chaddr}`);
    } else {
        lines.push(`${messageType} ${packet.chaddr}`);
    }

    if (SENT_STATES.has(normalizedState)) {
        appendValue(lines, 'address', packet.yiaddr === INADDR_ANY ? undefined : packet.yiaddr);
        appendValue(lines, 'netmask', packet.options[1]);
        appendValue(lines, 'router', packet.options[3]);
    }

    if (normalizedState === 'ACK' && activeLeases !== undefined) {
        lines.push(`Active Leases: ${activeLeases}`);
    }

    return lines;
}

function appendValue(lines: string[], label: string, value: OptionValue | undefined): void {

    if (value !== undefined) {
        lines.push(`    - ${label}: ${Array.isArray(value) ? value.join(', ') : String(value)}`);
    }
}
