import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';
import { isPublicAddress, safeFetch, RefusedAddress } from '../safe-fetch.js';

test('only public addresses are allowed', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '100.64.0.1', '169.254.169.254', '172.20.0.1', '192.168.1.1', '198.18.0.1', '224.0.0.1', '0.0.0.0', '::1', '::', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::7f00:1', '2002:7f00:1::', 'nonsense']) assert.equal(isPublicAddress(ip), false, ip);
  for (const ip of ['8.8.8.8', '76.76.21.21', '172.32.0.1', '2606:4700::1111']) assert.equal(isPublicAddress(ip), true, ip);
});
const serve = async (fn) => { const s = http.createServer(fn); await new Promise((r) => s.listen(0, '127.0.0.1', r)); return { url: `http://127.0.0.1:${s.address().port}/`, stop: () => { s.closeAllConnections(); s.close(); } }; };
const local = { allow: () => true, okUrl: () => true };
test('typed-in private addresses are refused in every spelling', async () => {
  for (const u of ['http://127.0.0.1/', 'http://2130706433/', 'http://0x7f.1/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://localhost/']) await assert.rejects(safeFetch(u), RefusedAddress, u);
});
test('a redirect to a private address is refused', async () => {
  const s = await serve((_q, r) => { r.writeHead(302, { location: 'http://10.0.0.5/' }).end(); });
  await assert.rejects(safeFetch(s.url, { okUrl: () => true, allow: (ip) => ip === '127.0.0.1' }), RefusedAddress); s.stop();
});
test('an endless page is cut off instead of filling memory', async () => {
  let sent = 0; const s = await serve((_q, r) => { const go = () => { while (!r.destroyed && r.write(Buffer.alloc(65536, 97))) sent += 65536; }; r.on('drain', go); go(); });
  const r = await safeFetch(s.url, local); assert.equal(r.html.length, 400_000); s.stop(); assert.ok(sent < 60e6);
});
test('a compressed bomb is cut off too, and normal gzip is readable', async () => {
  const bomb = zlib.gzipSync(Buffer.alloc(50e6)); const s = await serve((q, r) => { r.writeHead(200, { 'content-encoding': 'gzip' }); r.end(q.url === '/ok' ? zlib.gzipSync('<title>Hi</title>') : bomb); });
  assert.equal((await safeFetch(s.url, local)).html.length, 400_000); assert.equal((await safeFetch(s.url + 'ok', local)).html, '<title>Hi</title>'); s.stop();
});
