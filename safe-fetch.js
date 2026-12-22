// safe-fetch.js: fetch a page a stranger asked us to fetch, without letting
// them reach anything inside our own network.
//
// The address is checked at the moment of connecting (Node asks our lookup
// function and connects to exactly what it returns), so a domain that changes
// its answer between "check" and "connect" gains nothing. The body is read as a
// stream and cut off at a limit, so a huge page cannot exhaust memory.

import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';
import { lookup as dnsLookup } from 'node:dns';
import { BlockList, isIP } from 'node:net';

const blocked4 = new BlockList();
for (const [net, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]]) blocked4.addSubnet(net, bits, 'ipv4');
// Only ordinary public IPv6 space is allowed; tunnels that embed IPv4 are not.
const public6 = new BlockList(); public6.addSubnet('2000::', 3, 'ipv6');
const blocked6 = new BlockList();
for (const [net, bits] of [['2001::', 32], ['2001:db8::', 32], ['2002::', 16]]) blocked6.addSubnet(net, bits, 'ipv6');

export function isPublicAddress(ip) {
  const v = isIP(ip);
  if (v === 4) return !blocked4.check(ip, 'ipv4');
  if (v === 6) return public6.check(ip, 'ipv6') && !blocked6.check(ip, 'ipv6');
  return false;
}

export class RefusedAddress extends Error {}

const guardedLookup = (allow) => (host, opts, cb) => dnsLookup(host, { ...opts, all: true }, (err, list) => {
  if (err) return cb(err);
  if (!list.length || !list.every((a) => allow(a.address))) return cb(new RefusedAddress('address not allowed'));
  return opts.all ? cb(null, list) : cb(null, list[0].address, list[0].family);
});

function once(url, { allow, timeoutMs, maxBytes }) {
  return new Promise((resolve, reject) => {
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (isIP(host) && !allow(host)) return reject(new RefusedAddress('address not allowed'));
    const req = (url.protocol === 'https:' ? https : http).request(url, {
      agent: false, lookup: guardedLookup(allow), signal: AbortSignal.timeout(timeoutMs),
      headers: { 'User-Agent': 'NI-SiteCheck/1.0 (+https://nextimaginations.com)', Accept: 'text/html,*/*', 'Accept-Encoding': 'gzip, deflate, br' },
    }, (res) => {
      const out = { status: res.statusCode, header: (n) => String(res.headers[n] ?? ''), url: url.href, html: '' };
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) { res.destroy(); return resolve(out); }
      const enc = String(res.headers['content-encoding'] || '').toLowerCase();
      const unzip = enc === 'gzip' ? zlib.createGunzip() : enc === 'br' ? zlib.createBrotliDecompress() : enc === 'deflate' ? zlib.createInflate() : null;
      const body = unzip ? res.pipe(unzip) : res;
      const parts = []; let size = 0, settled = false;
      const finish = () => { if (settled) return; settled = true; out.html = Buffer.concat(parts).subarray(0, maxBytes).toString('utf8'); req.destroy(); resolve(out); };
      body.on('data', (c) => { parts.push(c); size += c.length; if (size >= maxBytes) finish(); });
      body.on('end', finish);
      body.on('error', (e) => { if (!settled) { settled = true; reject(e); } });
      res.on('error', (e) => { if (!settled) { settled = true; reject(e); } });
    });
    req.on('error', reject);
    req.end();
  });
}

const standardPort = (u) => ['http:', 'https:'].includes(u.protocol) && (!u.port || ['80', '443'].includes(u.port));

export async function safeFetch(start, { allow = isPublicAddress, okUrl = standardPort, timeoutMs = 9000, maxBytes = 400_000, maxRedirects = 3 } = {}) {
  let url = new URL(start);
  for (let hops = 0; ; hops++) {
    if (!okUrl(url)) throw new RefusedAddress('only standard web addresses');
    const r = await once(url, { allow, timeoutMs, maxBytes });
    const next = [301, 302, 303, 307, 308].includes(r.status) && r.header('location');
    if (!next) return r;
    if (hops >= maxRedirects) throw new Error('too many redirects');
    url = new URL(next, url);
  }
}
