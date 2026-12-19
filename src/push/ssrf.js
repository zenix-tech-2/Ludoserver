// Push endpoints are URLs chosen by users and later fetched by our worker. Never let them reach our own network.
import { isIP } from 'node:net';
import dns from 'node:dns/promises';

export function isPrivateIp(ip) {
  const v = isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  if (v === 6) {
    const x = ip.toLowerCase();
    if (x === '::1' || x === '::') return true;
    if (x.startsWith('::ffff:')) return isPrivateIp(x.slice(7));
    return /^f[cd]/.test(x) || /^fe[89ab]/.test(x) || x.startsWith('ff');
  }
  return true; // anything that is not an IP address is not acceptable here
}

/** Shape check at registration time (no network). Returns the parsed URL or throws. */
export function parseEndpoint(raw) {
  if (typeof raw !== 'string' || raw.length > 600) throw new Error('bad_endpoint');
  const u = new URL(raw);
  if (u.protocol !== 'https:' || u.username || u.password) throw new Error('bad_endpoint');
  if (isIP(u.hostname.replace(/^\[|\]$/g, '')) || u.hostname === 'localhost' || !u.hostname.includes('.')) throw new Error('bad_endpoint');
  if (u.port && u.port !== '443' && u.port !== '8443') throw new Error('bad_endpoint');
  return u;
}

/** Resolution check at send time: every address the name resolves to must be public. */
export async function assertPublicHost(url, lookup = dns.lookup) {
  const addrs = await lookup(new URL(url).hostname, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) throw new Error('private_address');
}
