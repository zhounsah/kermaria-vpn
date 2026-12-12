'use strict';
// Test fixture only. Key/certificate arrive over stdin, never through argv or disk.
const tls = require('node:tls');
const crypto = require('node:crypto');
const readline = require('node:readline');
const { once } = require('node:events');
const input = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let server, socket, config, payload, pending = Buffer.alloc(0), plain = Buffer.alloc(0);
let upgraded = false, received = 0, canDownload = false;
const paceMs = Number(process.env.KVP_LOOPBACK_PACE_MS || 0);
if (!Number.isFinite(paceMs) || paceMs < 0 || paceMs > 2500) throw Error('invalid fixture pacing');
let uploadStarted;
function fail(message) { console.error(message); process.exitCode = 1; if (socket) socket.destroy(); if (server) server.close(); input.close(); }
function consumeFrames(data) {
  plain = Buffer.concat([plain, data]);
  while (plain.length >= 2) {
    const size = plain.readUInt16BE(0);
    if (size !== payload.length) throw Error('invalid fixture frame length');
    if (plain.length < size + 2) break;
    if (!plain.subarray(2, 2 + size).equals(payload)) throw Error('fixture payload mismatch');
    received++;
    if (received > config.frames) throw Error('too many frames');
    plain = plain.subarray(size + 2);
    if (received === config.frames) {
      if (plain.length !== 0) throw Error('unexpected trailing fixture bytes');
      canDownload = true;
      console.log('received:' + received);
    }
  }
}
function consume(data) {
  if (!config.wss) { consumeFrames(data); return; }
  pending = Buffer.concat([pending, data]);
  if (!upgraded) {
    const end = pending.indexOf('\r\n\r\n');
    if (end < 0) { if (pending.length > 8192) throw Error('upgrade too large'); return; }
    const lines = pending.subarray(0, end).toString('ascii').split('\r\n');
    const headers = new Map(lines.slice(1).map(line => { const i = line.indexOf(':'); return [line.slice(0, i).toLowerCase(), line.slice(i + 1).trim()]; }));
    if (lines[0] !== 'GET /kermaria/data/v1 HTTP/1.1' || headers.get('sec-websocket-protocol') !== 'kermaria-data-v1' || !headers.get('sec-websocket-key')) throw Error('invalid WebSocket upgrade');
    const accept = crypto.createHash('sha1').update(headers.get('sec-websocket-key') + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\nSec-WebSocket-Protocol: kermaria-data-v1\r\n\r\n');
    upgraded = true; pending = pending.subarray(end + 4);
  }
  while (pending.length >= 2) {
    const first = pending[0], second = pending[1];
    if ((first & 0x80) === 0 || (first & 0x0f) !== 2 || (second & 0x80) === 0) throw Error('invalid client WebSocket frame');
    let length = second & 127, offset = 2;
    if (length === 126) { if (pending.length < 4) return; length = pending.readUInt16BE(2); offset = 4; }
    if (length === 127 || length > 65536) throw Error('oversize WebSocket frame');
    if (pending.length < offset + 4 + length) return;
    const mask = pending.subarray(offset, offset + 4); offset += 4;
    const body = Buffer.allocUnsafe(length);
    for (let i = 0; i < length; i++) body[i] = pending[offset + i] ^ mask[i & 3];
    pending = pending.subarray(offset + length); consumeFrames(body);
  }
}
async function download() {
  if (!canDownload) throw Error('download before verified upload');
  canDownload = false;
  const batch = Buffer.alloc((payload.length + 2) * config.batchSize);
  for (let i = 0; i < config.batchSize; i++) { const offset = i * (payload.length + 2); batch.writeUInt16BE(payload.length, offset); payload.copy(batch, offset + 2); }
  let packet = batch;
  if (config.wss) { const h = Buffer.alloc(4); h[0] = 0x82; h[1] = 126; h.writeUInt16BE(batch.length, 2); packet = Buffer.concat([h, batch]); }
  const started = performance.now();
  for (let i = 0; i < config.frames; i += config.batchSize) {
    const delay = started + paceMs * i / config.frames - performance.now();
    if (delay > 1) await new Promise(resolve => setTimeout(resolve, delay));
    if (!socket.write(packet)) await once(socket, 'drain');
  }
  console.log('sent:' + config.frames);
}
input.on('line', line => {
  if (!config) {
    try {
      config = JSON.parse(line); payload = Buffer.from(config.payload, 'base64');
      if (payload.length !== 1400 || config.frames !== 8192 || config.batchSize !== 32) throw Error('invalid fixture configuration');
      server = tls.createServer({ key: config.key, cert: config.cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: [config.wss ? 'http/1.1' : 'kermaria/4'] }, peer => {
        socket = peer; socket.setNoDelay(true);
        if (peer.alpnProtocol !== (config.wss ? 'http/1.1' : 'kermaria/4')) { fail('incorrect ALPN'); return; }
        peer.on('data', data => {
          try {
            consume(data);
            if (paceMs > 0 && received > 0 && received < config.frames) {
              uploadStarted ??= performance.now();
              const delay = uploadStarted + paceMs * received / config.frames - performance.now();
              if (delay > 1) { peer.pause(); setTimeout(() => peer.resume(), delay); }
            }
          } catch (error) { fail(error.message); }
        });
        peer.on('error', error => fail(error.message));
      });
      server.on('tlsClientError', error => fail(error.message));
      server.on('error', error => fail(error.message));
      server.listen(0, '127.0.0.1', () => console.log('port:' + server.address().port));
    } catch (error) { fail(error.message); }
  } else if (line === 'download') { download().catch(error => fail(error.message)); }
  else if (line === 'stop') { if (socket) socket.destroy(); server.close(); input.close(); }
  else fail('invalid fixture command');
});
