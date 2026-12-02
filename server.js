// Brinedark room relay. No dependencies. Passes messages between players who share a room code.
const http = require('http'), crypto = require('crypto');
const MAX_PLAYERS = 6, MAX_MSG = 16384, MAX_RATE = 120, MAX_ROOMS = 2000, MAX_TRIES = 8, MAX_IP = 40;
const clients = new Set();
const rooms = new Map(); // code -> { code, host, next, players: Map(id -> client), ver, pub, meta, banned: Set }
const asks = new Map(); // address -> room requests in the last minute
const bans = new Map(); // scrambled device or address -> time the ban ends
const byFriend = new Map(); // friend code -> client
const wrong = new Map(); // address -> wrong staff codes in the last ten minutes
let wrongAll = 0; // wrong staff codes from everyone in the last hour
// The staff codes live only in the server's own settings (OWNER_CODE and ADMIN_CODE), never in the game or in this file.
const low = s => (s || '').trim().toLowerCase(), ADMIN = low(process.env.ADMIN_CODE), OWNER = low(process.env.OWNER_CODE) || ADMIN, BAN_HOURS = 24 * 30, FOREVER = new Set((process.env.BANNED || '').split(/[\s,]+/).filter(Boolean));
const sha = t => crypto.createHash('sha256').update(t).digest();
const banned = c => FOREVER.has(c.dev) || (bans.get(c.dev) || 0) > Date.now() || (bans.get(c.who) || 0) > Date.now();
const tag = c => crypto.createHash('sha256').update('log' + c.dev).digest('hex').slice(0, 10);
const salt = crypto.randomBytes(16); // addresses are only kept in memory, scrambled, to limit guessing and keep removed players out

const server = http.createServer((q, s) => { s.writeHead(200, { 'Content-Type': 'text/plain' }); s.end('Brinedark relay: ' + rooms.size + ' rooms'); });
server.on('upgrade', (req, sock) => {
  const key = req.headers['sec-websocket-key'];
  if (!key || clients.size >= 400) return sock.destroy();
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64') + '\r\n\r\n');
  sock.setNoDelay(true);
  const c = { sock, buf: Buffer.alloc(0), room: null, id: 0, alive: true, count: 0, tries: 0, dev: '', friend: '', share: false, meta: '0,0,0', staff: 0, reports: 0, who: crypto.createHash('sha256').update(salt).update(String((req.headers['x-forwarded-for'] || '').split(',')[0] || sock.remoteAddress)).digest('hex').slice(0, 16) };
  clients.add(c);
  sock.on('data', d => { c.buf = Buffer.concat([c.buf, d]); parse(c); });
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
    const huge = n === 127; // length code 127 means a giant message; a real length of 127 is fine
    if (n === 126) { if (b.length < 4) return; n = b.readUInt16BE(2); o = 4; }
    if (huge || n > MAX_MSG || !masked || !fin) return bye(c, 1009);
    if (b.length < o + 4 + n) return;
    const mask = b.subarray(o, o + 4), data = Buffer.from(b.subarray(o + 4, o + 4 + n));
    for (let i = 0; i < n; i++) data[i] ^= mask[i & 3];
    c.buf = b.subarray(o + 4 + n);
    if (op === 8) return bye(c, 1000);
    if (op === 9) c.sock.write(frame(10, data.subarray(0, 125)));
    if (op === 1) { c.alive = true; if (++c.count > MAX_RATE) return bye(c, 1008); handle(c, data.toString('utf8')); }
  }
}
const ask = c => { const n = (asks.get(c.who) || 0) + 1; asks.set(c.who, n); return ++c.tries <= MAX_TRIES && n <= MAX_IP; };
const badge = c => 'O' + c.id + (c.staff === 1 && c.room.ver >= 13 ? 'a' : ''); // owner, or 'a' for admin
function open(c, ver, pub) {
  if (rooms.size >= MAX_ROOMS) return send(c, 'EServer is full');
  let code; do code = String(crypto.randomInt(0, 1000000)).padStart(6, '0'); while (rooms.has(code));
  rooms.set(code, { code, host: 1, next: 2, ver, pub, meta: '', banned: new Set(), players: new Map([[1, c]]) }); c.room = rooms.get(code); c.id = 1;
  send(c, 'R' + code + '|1|1');
}
function enter(c, r) {
  c.room = r; c.id = r.next++; send(c, 'R' + r.code + '|' + c.id + '|' + r.host);
  for (const p of r.players.values()) { send(p, 'P' + c.id); send(c, 'P' + p.id); }
  r.players.set(c.id, c); for (const p of r.players.values()) if (p.staff && p !== c) send(c, badge(p)); if (c.staff) for (const p of r.players.values()) send(p, badge(c));
}
const openTo = (c, ver) => [...rooms.values()].filter(r => r.pub && r.ver === ver && r.players.size < MAX_PLAYERS && !r.banned.has(c.who));
function handle(c, m) {
  const k = m[0], rest = m.slice(1);
  if ('CJQG'.includes(k) && banned(c)) { send(c, 'EYou are banned from online rooms'); return bye(c, 1008); }
  if (k === 'D') { // who is this: scrambled device, friend code, may friends join, name
    const p = rest.split('|'); if (c.dev || !/^[0-9a-f]{32}$/.test(p[0]) || !/^\d{8}$/.test(p[1] || '') || !/^\d{1,2},\d{1,2},\d{1,2}$/.test(p[3] || '')) return;
    c.dev = sha('brinedark' + p[0]).toString('hex').slice(0, 24); c.friend = p[1]; c.share = p[2] === '1'; c.meta = p[3]; byFriend.set(c.friend, c); return;
  }
  if (k === 'A') { // staff code
    const n = wrong.get(c.who) || 0; if (OWNER.length < 6) return send(c, 'A0The server has no staff code yet'); if (n >= 5 || wrongAll >= 60) return send(c, 'A0Locked. Try again later');
    const t = sha(low(rest)), own = crypto.timingSafeEqual(t, sha(OWNER)), adm = ADMIN.length >= 6 && crypto.timingSafeEqual(t, sha(ADMIN));
    if (own || adm) { c.staff = own ? 2 : 1; wrong.delete(c.who); send(c, own ? 'A1' : 'A1a'); if (c.room) for (const p of c.room.players.values()) send(p, badge(c)); } else { wrong.set(c.who, n + 1); wrongAll++; send(c, 'A0Wrong code'); console.log('wrong staff code'); } return;
  }
  if (k === 'W') { // which of my friends are playing
    if (!ask(c)) { send(c, 'EToo many tries. Wait a minute'); return bye(c, 1008); } const out = []; for (const f of rest.split(',').slice(0, 8)) { const p = byFriend.get(f); if (p && clients.has(p) && p.friend === f) out.push(f + ',' + p.meta + ',' + (p.share && p.room && p.room.players.size < MAX_PLAYERS && !p.room.banned.has(c.who) ? p.room.code : '')); } return send(c, 'W' + out.join(';'));
  }
  if (k === 'Y' && c.room) { // report: written to the server log, scrambled
    const p = c.room.players.get(+rest.split('|')[0]), why = String(rest.split('|')[1] || '').replace(/[^a-z ]/gi, '').slice(0, 20); if (p && p !== c && ++c.reports <= 6) console.log('REPORT', why, 'about', tag(p), p.dev, 'by', tag(c), 'room', c.room.code); return send(c, 'Y');
  }
  if (k === 'Z' && c.room && c.staff === 2) { // ban hammer
    const p = c.room.players.get(+rest); if (p && p !== c && p.staff !== 2) { const until = Date.now() + BAN_HOURS * 3600e3; if (p.dev) bans.set(p.dev, until); bans.set(p.who, Date.now() + 3600e3 * 12); c.room.banned.add(p.who); console.log('BAN', p.dev); send(p, 'EYou have been banned'); send(c, 'YBanned'); bye(p, 1000); } return;
  }
  if (k === 'C') {
    if (c.room) return;
    if (!ask(c)) { send(c, 'EToo many tries. Wait a minute'); return bye(c, 1008); }
    const [v, pub] = rest.split('|'); open(c, +v || 2, pub === '1');
  } else if (k === 'J') {
    if (c.room) return;
    if (!ask(c)) { send(c, 'EToo many tries. Wait a minute'); return bye(c, 1008); }
    const [code, v] = rest.split('|'), r = rooms.get(code);
    if (!r) return send(c, 'ENo room with that code');
    if (r.ver !== (+v || 2)) return send(c, 'EDifferent game version. Update the game');
    if (r.banned.has(c.who)) return send(c, 'EYou were removed from that room');
    if (r.players.size >= MAX_PLAYERS) return send(c, 'EThat room is full');
    enter(c, r);
  } else if (k === 'Q') { // quick play: fullest open public room, or a new one
    if (c.room) return; if (!ask(c)) { send(c, 'EToo many tries. Wait a minute'); return bye(c, 1008); }
    const l = openTo(c, +rest).sort((a, b) => b.players.size - a.players.size); if (l.length) enter(c, l[0]); else open(c, +rest, true);
  } else if (k === 'G') { // list public rooms
    if (!ask(c)) { send(c, 'EToo many tries. Wait a minute'); return bye(c, 1008); }
    send(c, 'G' + openTo(c, +rest).sort((a, b) => b.players.size - a.players.size).slice(0, 12).map(r => r.code + ',' + r.players.size + ',' + (r.meta || '0,0,0,0')).join(';'));
  } else if (k === 'U' && c.room && c.id === c.room.host) { if (/^\d{1,2},\d{1,2},\d{1,2},\d{1,2}$/.test(rest)) c.room.meta = rest; }
  else if (k === 'K' && c.room && (c.id === c.room.host || c.staff)) { const p = c.room.players.get(+rest); if (p && p !== c && p.staff < (c.staff || 1)) { c.room.banned.add(p.who); send(p, c.staff ? 'EYou were kicked' : 'EThe host removed you'); bye(p, 1000); } }
  else if (k === 'B' && c.room) { for (const p of c.room.players.values()) if (p !== c) send(p, 'M' + c.id + '|' + rest); }
  else if (k === 'T' && c.room) { const i = rest.indexOf('|'), p = c.room.players.get(+rest.slice(0, i)); if (p) send(p, 'M' + c.id + '|' + rest.slice(i + 1)); }
}
function leave(c) {
  const r = c.room; if (!r) { if (byFriend.get(c.friend) === c) byFriend.delete(c.friend); return; } c.room = null; r.players.delete(c.id);
  if (byFriend.get(c.friend) === c) byFriend.delete(c.friend);
  if (c.id === r.host && r.ver >= 11 && r.players.size) { r.host = Math.min(...r.players.keys()); for (const p of r.players.values()) { send(p, 'L' + c.id); send(p, 'N' + r.host); } }
  else if (c.id === r.host) { for (const p of r.players.values()) { p.room = null; send(p, 'X'); } rooms.delete(r.code); }
  else for (const p of r.players.values()) send(p, 'L' + c.id);
}
setInterval(() => { for (const c of clients) c.count = 0; }, 1000).unref();
setInterval(() => wrong.clear(), 600000).unref(); setInterval(() => { wrongAll = 0; for (const [k, t] of bans) if (t < Date.now()) bans.delete(k); }, 3600000).unref();
setInterval(() => { asks.clear(); for (const c of clients) c.tries = 0; }, 60000).unref();
setInterval(() => { for (const c of clients) { if (!c.alive) { bye(c, 1001); continue; } c.alive = false; c.sock.write(frame(9, Buffer.alloc(0))); } }, 25000).unref();
server.listen(process.env.PORT || 8130, process.env.HOST || '0.0.0.0', () => console.log('relay ready'));
