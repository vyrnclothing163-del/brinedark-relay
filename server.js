// Brinedark room relay. No dependencies. Passes messages between players who share a room code.
const http = require('http'), crypto = require('crypto');
const MAX_PLAYERS = 6, MAX_MSG = 16384, MAX_RATE = 120, MAX_ROOMS = 2000, MAX_TRIES = 8;
const clients = new Set();
const rooms = new Map(); // code -> { host, players: Map(id -> client), next }

const server = http.createServer((q, s) => { s.writeHead(200, { 'Content-Type': 'text/plain' }); s.end('Brinedark relay: ' + rooms.size + ' rooms'); });
server.on('upgrade', (req, sock) => {
  const key = req.headers['sec-websocket-key'];
  if (!key || clients.size >= 400) return sock.destroy();
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64') + '\r\n\r\n');
  sock.setNoDelay(true);
  const c = { sock, buf: Buffer.alloc(0), room: null, id: 0, alive: true, count: 0, tries: 0 };
  clients.add(c);
  sock.on('data', d => { c.alive = true; c.buf = Buffer.concat([c.buf, d]); parse(c); });
  const end = () => { if (clients.delete(c)) leave(c); sock.destroy(); };
  sock.on('close', end); sock.on('error', end);
});

function frame(op, data) {
  const n = data.length, h = n < 126 ? Buffer.from([0x80 | op, n]) : Buffer.from([0x80 | op, 126, n >> 8, n & 255]);
  return Buffer.concat([h, data]);
}
function bye(c, code) { // proper goodbye, so proxies pass it on at once
  if (!clients.delete(c)) return; leave(c);
  if (!c.sock.destroyed) c.sock.end(frame(8, Buffer.from([code >> 8, code & 255])));
  setTimeout(() => c.sock.destroy(), 1500).unref();
}
function send(c, text) {
  if (c.sock.destroyed) return;
  if (c.sock.writableLength > 1 << 20) return bye(c, 1008); // too slow to keep up
  c.sock.write(frame(1, Buffer.from(text)));
}
function parse(c) {
  while (c.buf.length >= 2 && clients.has(c)) {
    const b = c.buf, op = b[0] & 15, fin = b[0] & 128, masked = b[1] & 128; let n = b[1] & 127, o = 2;
    if (n === 126) { if (b.length < 4) return; n = b.readUInt16BE(2); o = 4; }
    if (n === 127 || n > MAX_MSG || !masked || !fin) return bye(c, 1009);
    if (b.length < o + 4 + n) return;
    const mask = b.subarray(o, o + 4), data = Buffer.from(b.subarray(o + 4, o + 4 + n));
    for (let i = 0; i < n; i++) data[i] ^= mask[i & 3];
    c.buf = b.subarray(o + 4 + n);
    if (op === 8) return bye(c, 1000);
    if (op === 9) c.sock.write(frame(10, data.subarray(0, 125)));
    if (op === 1) { if (++c.count > MAX_RATE) return bye(c, 1008); handle(c, data.toString('utf8')); }
  }
}
function handle(c, m) {
  const k = m[0], rest = m.slice(1);
  if (k === 'C') {
    if (c.room) return;
    if (rooms.size >= MAX_ROOMS) return send(c, 'EServer is full');
    let code; do code = String(crypto.randomInt(0, 1000000)).padStart(6, '0'); while (rooms.has(code));
    rooms.set(code, { code, host: 1, next: 2, players: new Map([[1, c]]) }); c.room = rooms.get(code); c.id = 1;
    send(c, 'R' + code + '|1|1');
  } else if (k === 'J') {
    if (c.room) return;
    if (++c.tries > MAX_TRIES) { send(c, 'EToo many tries'); return bye(c, 1008); }
    const r = rooms.get(rest);
    if (!r) return send(c, 'ENo room with that code');
    if (r.players.size >= MAX_PLAYERS) return send(c, 'EThat room is full');
    c.room = r; c.id = r.next++; send(c, 'R' + r.code + '|' + c.id + '|' + r.host);
    for (const p of r.players.values()) { send(p, 'P' + c.id); send(c, 'P' + p.id); }
    r.players.set(c.id, c);
  } else if (k === 'B' && c.room) { for (const p of c.room.players.values()) if (p !== c) send(p, 'M' + c.id + '|' + rest); }
  else if (k === 'T' && c.room) { const i = rest.indexOf('|'), p = c.room.players.get(+rest.slice(0, i)); if (p) send(p, 'M' + c.id + '|' + rest.slice(i + 1)); }
}
function leave(c) {
  const r = c.room; if (!r) return; c.room = null; r.players.delete(c.id);
  if (c.id === r.host) { for (const p of r.players.values()) { p.room = null; send(p, 'X'); } rooms.delete(r.code); }
  else for (const p of r.players.values()) send(p, 'L' + c.id);
}
setInterval(() => { for (const c of clients) c.count = 0; }, 1000).unref();
setInterval(() => { for (const c of clients) { if (!c.alive) { bye(c, 1001); continue; } c.alive = false; c.sock.write(frame(9, Buffer.alloc(0))); } }, 25000).unref();
server.listen(process.env.PORT || 8130, process.env.HOST || '0.0.0.0', () => console.log('relay ready'));
