'use strict';
/**
 * ssrf.js - the security gate every scan passes through.
 *
 * Rules:
 *  - only http and https
 *  - no credentials in the URL
 *  - hostname must resolve, and every resolved address must be public
 *  - ports limited to 80 and 443 (plus whatever SCAN_ALLOWED_PORTS adds)
 *  - redirects are followed manually and every hop is re-validated here
 *  - hostnames that are clearly internal are rejected before DNS
 */
const dns = require('dns').promises;
const net = require('net');
const { URL } = require('url');

const ALLOWED_PORTS = new Set([80, 443]);
const BLOCKED_HOSTNAMES = new Set([
  'localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback',
  'metadata', 'metadata.google.internal', 'instance-data'
]);
const BLOCKED_SUFFIXES = ['.local', '.internal', '.localdomain', '.home.arpa', '.lan', '.intranet', '.corp'];

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

// Every range that must never be fetched from a scanner.
const V4_BLOCKS = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 4], ['240.0.0.0', 4]
].map(([base, bits]) => {
  const n = ipv4ToInt(base);
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { base: (n & mask) >>> 0, mask };
});

function isPublicIPv4(ip) {
  const n = ipv4ToInt(ip);
  if (n === null) return false;
  return !V4_BLOCKS.some(b => ((n & b.mask) >>> 0) === b.base);
}

function isPublicIPv6(ip) {
  const v = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (v === '::' || v === '::1') return false;
  if (v.startsWith('::ffff:')) return isPublicIPv4(v.slice(7));
  // fc00::/7 unique local, fe80::/10 link local, ff00::/8 multicast, 2001:db8::/32 doc
  if (/^f[cd][0-9a-f]{2}:/.test(v)) return false;
  if (/^fe[89ab][0-9a-f]:/.test(v)) return false;
  if (/^ff[0-9a-f]{2}:/.test(v)) return false;
  if (v.startsWith('2001:db8')) return false;
  return true;
}

class ScanError extends Error {
  constructor(code, message, detail) {
    super(message);
    this.code = code;
    this.detail = detail || null;
  }
}

function normalizeInput(raw) {
  let s = String(raw || '').trim();
  if (!s) throw new ScanError('empty', 'No URL was given.');
  if (s.length > 2048) throw new ScanError('too_long', 'That URL is too long to scan.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  let u;
  try { u = new URL(s); } catch (e) { throw new ScanError('bad_url', 'That does not look like a web address.'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new ScanError('bad_scheme', 'Only http and https addresses can be scanned.');
  }
  if (u.username || u.password) throw new ScanError('credentials', 'Remove the username and password from the address.');
  u.hash = '';
  return u;
}

/**
 * Validates a URL and every IP it resolves to. Returns the parsed URL plus the
 * address that will be connected to, so the request cannot be re-resolved to a
 * different (internal) address between the check and the connection.
 */
async function assertSafe(rawUrl, allowedPorts) {
  const ports = allowedPorts || ALLOWED_PORTS;
  const u = normalizeInput(rawUrl);
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();

  if (BLOCKED_HOSTNAMES.has(host)) throw new ScanError('blocked_host', 'Internal hostnames cannot be scanned.');
  if (BLOCKED_SUFFIXES.some(sfx => host.endsWith(sfx))) throw new ScanError('blocked_host', 'Internal hostnames cannot be scanned.');
  if (/^\d+$/.test(host)) throw new ScanError('blocked_host', 'Numeric hostnames are not scanned.');

  const port = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
  if (!ports.has(port)) throw new ScanError('blocked_port', 'Only ports 80 and 443 can be scanned (port ' + port + ' was requested).');

  let addresses;
  if (net.isIP(host)) {
    addresses = [{ address: host, family: net.isIPv6(host) ? 6 : 4 }];
  } else {
    try {
      addresses = await dns.lookup(host, { all: true, verbatim: true });
    } catch (e) {
      throw new ScanError('dns_failed', 'That hostname does not resolve (' + (e.code || 'DNS error') + ').');
    }
  }
  if (!addresses.length) throw new ScanError('dns_failed', 'That hostname does not resolve.');

  for (const a of addresses) {
    const ok = a.family === 6 ? isPublicIPv6(a.address) : isPublicIPv4(a.address);
    if (!ok) {
      throw new ScanError('blocked_ip', 'That address points at a private or internal network, so it will not be scanned.');
    }
  }
  return { url: u, address: addresses[0].address, family: addresses[0].family, port };
}

module.exports = { assertSafe, normalizeInput, ScanError, isPublicIPv4, isPublicIPv6, ALLOWED_PORTS };
