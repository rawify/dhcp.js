
export const DHCPDISCOVER = 1 as const;
export const DHCPOFFER = 2 as const;
export const DHCPREQUEST = 3 as const;
export const DHCPDECLINE = 4 as const;
export const DHCPACK = 5 as const;
export const DHCPNAK = 6 as const;
export const DHCPRELEASE = 7 as const;
export const DHCPINFORM = 8 as const;
export const DHCPFORCERENEW = 9 as const;
export const DHCPLEASEQUERY = 10 as const;
export const DHCPLEASEUNASSIGNED = 11 as const;
export const DHCPLEASEUNKNOWN = 12 as const;
export const DHCPLEASEACTIVE = 13 as const;
export const DHCPBULKLEASEQUERY = 14 as const;
export const DHCPLEASEQUERYDONE = 15 as const;
export const DHCPACTIVELEASEQUERY = 16 as const;
export const DHCPLEASEQUERYSTATUS = 17 as const;
export const DHCPTLS = 18 as const;

export const SERVER_PORT = 67;
export const CLIENT_PORT = 68;
export const INADDR_ANY = '0.0.0.0';
export const INADDR_BROADCAST = '255.255.255.255';
export const BOOTREQUEST = 1;
export const BOOTREPLY = 2;
export const DEFAULT_DHCP_MESSAGE_SIZE = 576;
export const ETHERNET_DHCP_MESSAGE_SIZE = 1472;

export type DhcpMessageType
    = | typeof DHCPDISCOVER
  | typeof DHCPOFFER
  | typeof DHCPREQUEST
  | typeof DHCPDECLINE
  | typeof DHCPACK
  | typeof DHCPNAK
  | typeof DHCPRELEASE
  | typeof DHCPINFORM
  | typeof DHCPFORCERENEW
  | typeof DHCPLEASEQUERY
  | typeof DHCPLEASEUNASSIGNED
  | typeof DHCPLEASEUNKNOWN
  | typeof DHCPLEASEACTIVE
  | typeof DHCPBULKLEASEQUERY
  | typeof DHCPLEASEQUERYDONE
  | typeof DHCPACTIVELEASEQUERY
  | typeof DHCPLEASEQUERYSTATUS
  | typeof DHCPTLS;
