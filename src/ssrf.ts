import dns from 'node:dns';
import net from 'node:net';

export type SsrfErrorCode =
  | 'INVALID_URL'
  | 'UNSUPPORTED_PROTOCOL'
  | 'EMBEDDED_CREDENTIALS_REJECTED'
  | 'NON_STANDARD_PORT_REJECTED'
  | 'BLOCKED_HOSTNAME'
  | 'DNS_RESOLUTION_FAILED'
  | 'SSRF_BLOCKED_IP';

export class SsrfError extends Error {
  public readonly code: SsrfErrorCode;

  constructor(code: SsrfErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'SsrfError';
    this.code = code;
    Object.setPrototypeOf(this, SsrfError.prototype);
  }
}

const IPV4_BLOCKED_CIDRS = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '255.255.255.255/32'
];

const IPV6_BLOCKED_CIDRS = [
  '::/128',
  '::1/128',
  '64:ff9b::/96',
  '100::/64',
  '2001::/32',
  '2001:20::/28',
  '2001:db8::/32',
  '2002::/16',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8'
];

function ipv4ToLong(ip: string): number {
  return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
}

function isIpv4InCidr(ip: string, cidr: string): boolean {
  const [range, bits] = cidr.split('/');
  const prefixLen = parseInt(bits, 10);
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipv4ToLong(ip) & mask) === (ipv4ToLong(range) & mask);
}

function ipv6ToBigInt(ip: string): bigint {
  if (ip.toLowerCase().startsWith('::ffff:') && ip.includes('.')) {
    const parts = ip.slice(7).split('.').map(Number);
    return (
      (BigInt(0xffff) << 32n) |
      (BigInt(parts[0]) << 24n) |
      (BigInt(parts[1]) << 16n) |
      (BigInt(parts[2]) << 8n) |
      BigInt(parts[3])
    );
  }

  let sections = ip.split(':');
  const dblColon = ip.indexOf('::');
  if (dblColon !== -1) {
    const left = ip.slice(0, dblColon).split(':').filter(Boolean);
    const right = ip.slice(dblColon + 2).split(':').filter(Boolean);
    const missing = Math.max(0, 8 - (left.length + right.length));
    sections = [...left, ...Array(missing).fill('0'), ...right];
  }
  let res = 0n;
  for (const s of sections) {
    res = (res << 16n) | BigInt(parseInt(s || '0', 16));
  }
  return res;
}

function isIpv6InCidr(ip: string, cidr: string): boolean {
  const [range, bits] = cidr.split('/');
  const prefixLen = BigInt(parseInt(bits, 10));
  const mask =
    prefixLen === 0n ? 0n : ((1n << 128n) - 1n) ^ ((1n << (128n - prefixLen)) - 1n);
  return (ipv6ToBigInt(ip) & mask) === (ipv6ToBigInt(range) & mask);
}

export function isIpBlocked(ip: string): { blocked: boolean; reason?: string } {
  const family = net.isIP(ip);
  if (family === 0) {
    return { blocked: true, reason: `Invalid IP format: ${ip}` };
  }

  if (family === 4) {
    for (const cidr of IPV4_BLOCKED_CIDRS) {
      if (isIpv4InCidr(ip, cidr)) {
        return { blocked: true, reason: `IPv4 ${ip} is in restricted range ${cidr}` };
      }
    }
    return { blocked: false };
  }

  // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (ip.toLowerCase().startsWith('::ffff:')) {
    const suffix = ip.slice(7);
    if (suffix.includes('.')) {
      return isIpBlocked(suffix);
    }
    const parts = suffix.split(':');
    if (parts.length <= 2) {
      const hex = parts.map((p) => p.padStart(4, '0')).join('');
      if (hex.length === 8) {
        const b1 = parseInt(hex.slice(0, 2), 16);
        const b2 = parseInt(hex.slice(2, 4), 16);
        const b3 = parseInt(hex.slice(4, 6), 16);
        const b4 = parseInt(hex.slice(6, 8), 16);
        return isIpBlocked(`${b1}.${b2}.${b3}.${b4}`);
      }
    }
  }

  for (const cidr of IPV6_BLOCKED_CIDRS) {
    if (isIpv6InCidr(ip, cidr)) {
      return { blocked: true, reason: `IPv6 ${ip} is in restricted range ${cidr}` };
    }
  }
  return { blocked: false };
}

export function validateUrlStructure(rawUrl: string): URL {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw new SsrfError('INVALID_URL', 'URL is missing or not a string.');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfError('INVALID_URL', `Invalid URL syntax: '${rawUrl}'`);
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new SsrfError(
      'UNSUPPORTED_PROTOCOL',
      `Protocol '${parsed.protocol}' is not allowed. Only http: and https: are permitted.`
    );
  }

  if (parsed.username || parsed.password) {
    throw new SsrfError(
      'EMBEDDED_CREDENTIALS_REJECTED',
      'URLs containing embedded credentials are forbidden.'
    );
  }

  if (parsed.port) {
    const allowedPort = parsed.protocol === 'https:' ? '443' : '80';
    if (parsed.port !== allowedPort) {
      throw new SsrfError(
        'NON_STANDARD_PORT_REJECTED',
        `Port '${parsed.port}' is rejected. Only standard port ${allowedPort} is permitted.`
      );
    }
  }

  const rawHostMatch = rawUrl.trim().match(/^https?:\/\/([^/?#:]+)/i);
  const rawHost = rawHostMatch ? rawHostMatch[1].trim() : '';
  if (
    /^0x[0-9a-f]+$/i.test(rawHost) ||
    /^\d+$/.test(rawHost) ||
    /^0[0-7]+(\.0[0-7]+)*$/.test(rawHost)
  ) {
    throw new SsrfError(
      'BLOCKED_HOSTNAME',
      `Obfuscated numeric IP notation '${rawHost}' is forbidden.`
    );
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').trim();
  if (!hostname) {
    throw new SsrfError('BLOCKED_HOSTNAME', 'Hostname cannot be empty.');
  }

  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.corp') ||
    hostname === 'metadata.google.internal' ||
    hostname === 'metadata'
  ) {
    throw new SsrfError('BLOCKED_HOSTNAME', `Hostname '${hostname}' is local or reserved.`);
  }

  if (net.isIP(hostname)) {
    const check = isIpBlocked(hostname);
    if (check.blocked) {
      throw new SsrfError('SSRF_BLOCKED_IP', check.reason || `IP '${hostname}' is blocked.`);
    }
  }

  return parsed;
}

export interface ResolvedSafeUrl {
  url: URL;
  hostname: string;
  pinnedAddress: string | null;
  pinnedFamily: 4 | 6 | null;
}

/**
 * Creates a dns.lookup-compatible callback pinned strictly to a previously validated IP.
 * Eliminates TOCTOU / DNS rebinding between validation and socket connect.
 */
export function createPinnedLookup(
  pinnedAddress: string,
  pinnedFamily: 4 | 6
): (
  hostname: string,
  options: dns.LookupOptions | number | ((err: NodeJS.ErrnoException | null, address: string, family: number) => void),
  callback?: (err: NodeJS.ErrnoException | null, address: any, family?: number) => void
) => void {
  return (_hostname, optionsOrCb, maybeCb) => {
    const cb = (typeof optionsOrCb === 'function' ? optionsOrCb : maybeCb) as
      | ((err: NodeJS.ErrnoException | null, address: any, family?: number) => void)
      | undefined;
    if (typeof cb !== 'function') return;
    const opts = typeof optionsOrCb === 'object' && optionsOrCb !== null ? optionsOrCb : {};
    if (opts.all) {
      cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
    } else {
      cb(null, pinnedAddress, pinnedFamily);
    }
  };
}

export async function validateAndResolveUrl(
  rawUrl: string,
  options?: { skipDns?: boolean; lookupFn?: typeof dns.promises.lookup }
): Promise<ResolvedSafeUrl> {
  const parsed = validateUrlStructure(rawUrl);
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').trim();
  if (options?.skipDns) {
    return { url: parsed, hostname, pinnedAddress: null, pinnedFamily: null };
  }

  const literalFamily = net.isIP(hostname);
  if (literalFamily === 4 || literalFamily === 6) {
    const check = isIpBlocked(hostname);
    if (check.blocked) {
      throw new SsrfError('SSRF_BLOCKED_IP', check.reason || `Blocked IP literal: ${hostname}`);
    }
    return { url: parsed, hostname, pinnedAddress: hostname, pinnedFamily: literalFamily };
  }

  const lookup = options?.lookupFn ?? dns.promises.lookup;
  let records: dns.LookupAddress[];
  try {
    records = await lookup(hostname, { all: true, verbatim: true });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SsrfError('DNS_RESOLUTION_FAILED', `DNS lookup failed for '${hostname}': ${msg}`);
  }

  if (!records || records.length === 0) {
    throw new SsrfError('DNS_RESOLUTION_FAILED', `No DNS records found for '${hostname}'.`);
  }

  for (const record of records) {
    const check = isIpBlocked(record.address);
    if (check.blocked) {
      throw new SsrfError(
        'SSRF_BLOCKED_IP',
        `Host '${hostname}' resolved to blocked IP ${record.address} (${check.reason}).`
      );
    }
  }

  const first = records[0];
  const fam: 4 | 6 = first.family === 6 || net.isIP(first.address) === 6 ? 6 : 4;
  return { url: parsed, hostname, pinnedAddress: first.address, pinnedFamily: fam };
}
