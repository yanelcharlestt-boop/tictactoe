import { getStore } from '@netlify/blobs';
import crypto from 'node:crypto';
export const config = { path: '/api/relay' };
const OWNER = 'charlezoz';
const json = (o) => new Response(JSON.stringify(o), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const safe = (k) => /^[\w./:-]{1,120}$/.test(k) && !['__proto__', 'constructor', 'prototype'].includes(k);

export default async (req) => {
  if (req.method !== 'POST') return json({ error: 'POST only' });
  const db = getStore({ name: 'ttt', consistency: 'strong' });
  const get = (k) => db.get(k, { type: 'json' });
  // change one stored item safely, even when two players write at once
  async function change(key, fn) {
    for (let i = 0; i < 8; i++) {
      const cur = await db.getWithMetadata(key, { type: 'json' });
      const val = cur ? cur.data : {};
      if (fn(val) === false) return val;
      const r = await db.setJSON(key, val, cur ? { onlyIfMatch: cur.etag } : { onlyIfNew: true });
      if (r.modified) return val;
    }
    throw new Error('busy');
  }
  let b;
  try { const t = await req.text(); if (t.length > 100000) throw 0; b = JSON.parse(t); } catch { return json({ error: 'Bad request.' }); }

  if (b.auth) {
    const name = String(b.name || '').trim(), key = name.toLowerCase(), pw = String(b.pw || '');
    if (!/^[\w .-]{2,20}$/.test(name)) return json({ error: 'Use 2 to 20 letters or numbers for your name.' });
    if (pw.length < 4 || pw.length > 100) return json({ error: 'Use a password of at least 4 characters.' });
    let u = await get('user/' + key);
    if (b.auth === 'up') {
      if (u) return json({ error: 'That name is taken.' });
      const salt = crypto.randomBytes(16).toString('hex');
      u = { id: 'u' + crypto.randomBytes(8).toString('hex'), name, country: String(b.country || '').slice(0, 3), created: Date.now(), salt, hash: hash(pw, salt) };
      const r = await db.setJSON('user/' + key, u, { onlyIfNew: true });
      if (!r.modified) return json({ error: 'That name is taken.' });
    } else if (!u || hash(pw, u.salt) !== u.hash) return json({ error: 'Wrong name or password.' });
    const token = crypto.randomBytes(24).toString('hex');
    await db.setJSON('token/' + token, { id: u.id, key });
    return json({ token, user: { id: u.id, name: u.name, country: u.country, created: u.created } });
  }

  const who = /^[a-f0-9]{48}$/.test(b.token || '') ? await get('token/' + b.token) : null;
  if (!who) return json({ error: 'signin' });
  const admin = who.key === OWNER, now = Date.now(), peer = String(b.peer || '').slice(0, 24);
  const own = 'data/users/' + who.id;
  const allowed = (c) => safe(c) && (!c.startsWith('data/') || c === own);
  const rooms = {}, acks = [], cols = {};
  const ops = (Array.isArray(b.ops) ? b.ops : []).slice(0, 30);

  for (const [name, presence] of Object.entries(b.rooms || {}).slice(0, 16)) {
    if (!safe(name) || !safe(peer)) continue;
    const pres = JSON.stringify(presence || {}).length <= 1200 ? presence : {};
    const sends = ops.filter((m) => m.t === 'emit' && m.room === name && JSON.stringify(m.data ?? null).length <= 4096 && (admin || (m.topic !== 'nt' && m.topic !== 'ow')));
    const room = await change('room/' + name, (r) => {
      r.seq ||= 0; r.msgs ||= []; r.peers ||= {};
      const me = r.peers[peer];
      if (me && me.by !== who.id) return false;
      if (!sends.length && me && now - me.at < 10000 && JSON.stringify(me.presence) === JSON.stringify(pres)) return false;
      for (const k in r.peers) if (now - r.peers[k].at > 45000) delete r.peers[k];
      r.peers[peer] = { by: who.id, presence: pres, at: now };
      for (const m of sends) r.msgs.push({ seq: ++r.seq, at: now, topic: String(m.topic).slice(0, 24), data: m.data, peer, by: who.id });
      r.msgs = r.msgs.filter((m) => now - m.at < 90000).slice(-100);
    });
    const since = b.since?.[name];
    rooms[name] = {
      seq: room.seq,
      msgs: room.msgs.filter((m) => since === undefined ? m.peer === peer && m.at === now : m.seq > since),
      peers: Object.entries(room.peers).filter(([, p]) => now - p.at < 45000).map(([k, p]) => ({ peer: k, ...p }))
    };
  }

  for (const m of ops) {
    if (m.t !== 'kv.set' && m.t !== 'kv.del') continue;
    const col = String(m.col), id = String(m.id);
    let ok = allowed(col) && safe(id) && (admin || (col !== 'site' && col !== 'tourneys' && col !== 'resets')) && JSON.stringify(m.data ?? null).length <= 60000;
    if (col === 'lb' && id !== who.id) ok = false;                       // you can only write your own leaderboard line
    if ((col === 'chat' || col === 'reports') && !admin && m.t === 'kv.del') ok = false;
    if (ok && col === 'resets') {                                        // owner resets a password
      const key = id.toLowerCase(), u = await get('user/' + key), pw = String(m.data?.pw || '');
      if (!u || pw.length < 4) ok = false;
      else { u.salt = crypto.randomBytes(16).toString('hex'); u.hash = hash(pw, u.salt); await db.setJSON('user/' + key, u); }
    } else if (ok) await change('col/' + col, (c) => {
      if (m.t === 'kv.del') delete c[id];
      else if ((col === 'chat' || col === 'reports') && c[id]) ok = false;   // messages and reports cannot be edited
      else { c[id] = m.merge ? { ...c[id], ...m.data } : m.data; if (col === 'chat') { const k = Object.keys(c); if (k.length > 300) k.sort().slice(0, k.length - 300).forEach((x) => delete c[x]); } }
      if (!ok) return false;
    });
    acks.push({ t: 'ack', rid: m.rid, ok, ...(ok ? {} : { code: 'not_permitted', error: 'Not allowed.' }) });
  }

  for (const c of (Array.isArray(b.subs) ? b.subs : []).slice(0, 12)) {
    if (allowed(c) && c !== 'resets' && (c !== 'reports' || admin)) cols[c] = Object.entries((await get('col/' + c)) || {}).map(([id, data]) => ({ id, data }));
  }
  return json({ admin, acks, rooms, cols });
};
