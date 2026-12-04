import net from 'node:net';

import { ipv6Groups } from './safe-http.js';

/**
 * Key of a client address for in-memory rate limiters (login, bootstrap). A limit per full address means nothing
 * for IPv6: one machine normally owns a whole /64 and can use a new address for every request. So:
 *   - IPv4                         -> the address
 *   - IPv4-mapped IPv6 (::ffff:a.b.c.d, as a dual-stack socket reports IPv4 clients) -> the IPv4 address
 *   - any other IPv6               -> its /64 ("2001:db8:1:2::/64"), zone id ignored
 *   - not an IP address            -> the text itself (at most 64 characters; Express gives an IP or nothing)
 *   - nothing                      -> "unknown" (all such clients share one bucket)
 * Only for limiter keys: audit events keep the real address (auditIpFromRequest).
 */
export function rateLimitKey(address: string | null | undefined): string {
  let ip = String(address ?? '').trim().toLowerCase();
  if (!ip) return 'unknown';
  const zone = ip.indexOf('%');
  if (zone > 0) ip = ip.slice(0, zone);
  if (net.isIPv4(ip)) return ip;
  const g = ipv6Groups(ip);
  if (!g) return ip.slice(0, 64);
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
  }
  return `${g.slice(0, 4).map((x) => x.toString(16)).join(':')}::/64`;
}
