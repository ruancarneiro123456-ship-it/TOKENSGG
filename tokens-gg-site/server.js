'use strict';
// Servidor do TOKENS.GG: serve o site e faz o login com Discord (OAuth2, authorization code).
// Sem dependências: usa só módulos nativos do Node 18+.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { pipeline } = require('node:stream/promises');

const env = process.env;
const missing = ['DISCORD_CLIENT_ID', 'DISCORD_CLIENT_SECRET', 'DISCORD_REDIRECT_URI', 'SESSION_SECRET'].filter((k) => !env[k]);
if (missing.length) {
  console.error('Faltam variáveis no .env: ' + missing.join(', '));
  process.exit(1);
}
if (env.SESSION_SECRET.length < 32) {
  console.error('SESSION_SECRET precisa ter pelo menos 32 caracteres.');
  process.exit(1);
}

const PORT = Number(env.PORT) || 3000;
const PROD = env.NODE_ENV === 'production';
const BOT = env.DISCORD_BOT_TOKEN;
const GUILD = env.DISCORD_GUILD_ID;
const ROLE = env.DISCORD_ROLE_ID;
const JOIN = Boolean(BOT && GUILD);
const API = 'https://discord.com/api/v10';
const SESSION_MS = 7 * 24 * 3600 * 1000;
const PUBLIC_DIR = path.join(__dirname, 'public');

// ---------- sessão assinada (cookie HttpOnly) ----------
function mac(body) {
  return crypto.createHmac('sha256', env.SESSION_SECRET).update(body).digest('base64url');
}
function sign(obj) {
  const body = Buffer.from(JSON.stringify(obj)).toString('base64url');
  return body + '.' + mac(body);
}
function unsign(token) {
  if (typeof token !== 'string') return null;
  const i = token.indexOf('.');
  if (i < 1) return null;
  const body = token.slice(0, i);
  const a = Buffer.from(token.slice(i + 1));
  const b = Buffer.from(mac(body));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const obj = JSON.parse(Buffer.from(body, 'base64url').toString());
    return obj.exp > Date.now() ? obj : null;
  } catch {
    return null;
  }
}
function readCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function setCookie(res, name, value, maxAgeSec) {
  const attrs = [`${name}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAgeSec}`];
  if (PROD) attrs.push('Secure');
  const prev = res.getHeader('Set-Cookie') || [];
  res.setHeader('Set-Cookie', [].concat(prev, attrs.join('; ')));
}
function currentUser(req) {
  const s = unsign(readCookies(req).tk_session);
  return s ? { id: s.id, username: s.username, name: s.name, avatar: s.avatar } : null;
}

// ---------- respostas ----------
function json(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function redirect(res, location) {
  res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' });
  res.end();
}

// ---------- login com Discord ----------
function startAuth(req, res) {
  const state = crypto.randomBytes(16).toString('hex');
  setCookie(res, 'tk_state', sign({ s: state, exp: Date.now() + 10 * 60 * 1000 }), 600);
  const q = new URLSearchParams({
    client_id: env.DISCORD_CLIENT_ID,
    response_type: 'code',
    redirect_uri: env.DISCORD_REDIRECT_URI,
    scope: JOIN ? 'identify guilds.join' : 'identify',
    state,
    prompt: 'none',
  });
  redirect(res, 'https://discord.com/oauth2/authorize?' + q);
}

async function discordFetch(url, opts) {
  return fetch(url, { ...opts, signal: AbortSignal.timeout(8000) });
}

async function finishAuth(req, res, url) {
  if (url.searchParams.get('error')) return redirect(res, '/?login=cancelado');
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const saved = unsign(readCookies(req).tk_state);
  setCookie(res, 'tk_state', '', 0);
  if (!code || !state || !saved || saved.s !== state) return redirect(res, '/?login=erro');

  const tr = await discordFetch(API + '/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: env.DISCORD_CLIENT_ID,
      client_secret: env.DISCORD_CLIENT_SECRET,
      grant_type: 'authorization_code',
      code,
      redirect_uri: env.DISCORD_REDIRECT_URI,
    }),
  });
  if (!tr.ok) throw new Error('troca de código falhou: ' + tr.status);
  const tok = await tr.json();

  const ur = await discordFetch(API + '/users/@me', { headers: { Authorization: 'Bearer ' + tok.access_token } });
  if (!ur.ok) throw new Error('leitura do usuário falhou: ' + ur.status);
  const u = await ur.json();

  if (JOIN) {
    // Opcional: coloca a pessoa no seu servidor e dá um cargo. Falhas aqui não impedem o login.
    try {
      await discordFetch(`${API}/guilds/${GUILD}/members/${u.id}`, {
        method: 'PUT',
        headers: { Authorization: 'Bot ' + BOT, 'Content-Type': 'application/json' },
        body: JSON.stringify({ access_token: tok.access_token }),
      });
      if (ROLE) {
        await discordFetch(`${API}/guilds/${GUILD}/members/${u.id}/roles/${ROLE}`, {
          method: 'PUT',
          headers: { Authorization: 'Bot ' + BOT },
        });
      }
    } catch (e) {
      console.error('aviso: não foi possível adicionar ao servidor:', e.message);
    }
  }

  const session = {
    id: u.id,
    username: u.username,
    name: u.global_name || u.username,
    avatar: u.avatar || null,
    exp: Date.now() + SESSION_MS,
  };
  upsertUser(session);
  setCookie(res, 'tk_session', sign(session), SESSION_MS / 1000);
  redirect(res, '/');
}

// ---------- arquivos estáticos ----------
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};
function serveStatic(req, res, pathname) {
  let rel;
  try {
    rel = decodeURIComponent(pathname === '/' ? '/index.html' : pathname);
  } catch {
    res.writeHead(400);
    return res.end('Pedido inválido');
  }
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!file.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(404);
    return res.end('Não encontrado');
  }
  fs.readFile(file, (err, buf) => {
    if (err) {
      res.writeHead(404);
      return res.end('Não encontrado');
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(req.method === 'HEAD' ? undefined : buf);
  });
}

// ---------- armazenamento (arquivo JSON, ok para começar; troque por Postgres/SQLite ao crescer) ----------
const DEMO = env.DEMO === '1' || (!PROD && env.DEMO !== '0'); // PIX e resultados simulados
const DATA_DIR = env.DATA_DIR || path.join(__dirname, 'data'); // no Render com Disk: DATA_DIR=/var/data
const DB_FILE = path.join(DATA_DIR, 'db.json');
const FEE_PCT = 10;
const BET_FEE_C = 50; // centavos
const MIN_WD_C = 2000;
// Mercado Pago: o token fica SÓ nas variáveis de ambiente (Render > Environment), nunca no código.
const MP_TOKEN = env.MP_ACCESS_TOKEN;
const MP_BASE = env.MP_API_BASE || 'https://api.mercadopago.com';
const MP_EMAIL = env.MP_PAYER_EMAIL || 'test_user_123@testuser.com';
const MP_SECRET = env.MP_WEBHOOK_SECRET; // opcional: "assinatura secreta" dos webhooks
// Painel admin: IDs do Discord (separados por vírgula) de quem pode abrir /admin.html
const ADMINS = new Set(String(env.ADMIN_IDS || '').split(',').map((x) => x.trim()).filter(Boolean));
if (!ADMINS.size) console.error('AVISO: ADMIN_IDS vazio. O painel /admin.html fica desativado.');
let PUBLIC_ORIGIN = '';
try {
  PUBLIC_ORIGIN = new URL(env.DISCORD_REDIRECT_URI).origin;
} catch {}
if (!DEMO && !MP_TOKEN) console.error('AVISO: MP_ACCESS_TOKEN não definido. Depósitos por PIX vão falhar.');
let db = { users: {}, deposits: {}, withdrawals: {}, disputes: {}, matches: {} };
try {
  db = { ...db, ...JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) };
} catch {}
function persist() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DB_FILE);
}
class HttpError extends Error {
  constructor(status, msg) {
    super(msg);
    this.status = status;
  }
}
const fail = (status, msg) => {
  throw new HttpError(status, msg);
};
const cents = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.round(n * 100) : NaN;
};

function upsertUser(u) {
  let r = db.users[u.id];
  if (!r) {
    r = db.users[u.id] = { id: u.id, balance: 0, tx: [], holds: {} };
    if (DEMO) {
      r.balance = 5000;
      addTx(r, 'Crédito de demonstração', 5000, 'Concluído');
    }
  }
  r.username = u.username;
  r.name = u.name;
  persist();
  return r;
}
function addTx(r, label, amt, st, ref) {
  const x = { t: Date.now(), label, amt, st: st || 'Concluído' };
  if (ref) x.ref = ref; // liga a linha do extrato ao saque, para o painel atualizar o status dela
  r.tx.unshift(x);
  if (r.tx.length > 300) r.tx.length = 300;
}
function walletView(r) {
  return {
    balance: r.balance / 100,
    tx: r.tx.slice(0, 60).map((t) => ({ t: t.t, label: t.label, amt: t.amt / 100, st: t.st })),
    demo: DEMO,
    minWithdraw: MIN_WD_C / 100,
  };
}

// ---------- carteira ----------
async function mpFetch(pathname, opts = {}) {
  if (!MP_TOKEN) fail(503, 'Depósito por PIX não configurado.');
  const r = await fetch(MP_BASE + pathname, {
    ...opts,
    headers: { Authorization: 'Bearer ' + MP_TOKEN, 'Content-Type': 'application/json', ...(opts.headers || {}) },
    signal: AbortSignal.timeout(15000),
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, data };
}

// Cria a cobrança PIX no Mercado Pago e devolve o "copia e cola" e o QR Code.
async function createPixCharge(dep) {
  const body = {
    transaction_amount: Number((dep.cents / 100).toFixed(2)),
    description: 'Deposito TOKENS.GG',
    payment_method_id: 'pix',
    external_reference: dep.id, // é assim que o pagamento volta para o depósito certo
    payer: { email: MP_EMAIL },
  };
  if (PUBLIC_ORIGIN.startsWith('https://')) body.notification_url = PUBLIC_ORIGIN + '/webhooks/pix';
  const r = await mpFetch('/v1/payments', { method: 'POST', headers: { 'X-Idempotency-Key': 'dep-' + dep.id }, body: JSON.stringify(body) });
  const td = r.data && r.data.point_of_interaction && r.data.point_of_interaction.transaction_data;
  if (!r.ok || !td || !td.qr_code) {
    console.error('Erro do Mercado Pago ao criar PIX:', r.status, JSON.stringify(r.data));
    fail(502, 'Não foi possível gerar o PIX agora. Tente de novo em instantes.');
  }
  dep.mpId = String(r.data.id);
  return { copyPaste: td.qr_code, qr: td.qr_code_base64 ? 'data:image/png;base64,' + td.qr_code_base64 : null };
}

// Pergunta ao Mercado Pago o que aconteceu com o pagamento e credita só se estiver aprovado.
// Nunca confia no que chegou no webhook: o status e o valor vêm da API deles.
async function settlePayment(paymentId) {
  const id = String(paymentId || '');
  if (!/^\d{1,20}$/.test(id)) return false;
  const r = await mpFetch('/v1/payments/' + id);
  if (!r.ok) return false;
  const p = r.data;
  const dep = db.deposits[String(p.external_reference || '')];
  if (!dep || dep.mpId !== id) return false;
  if (p.status === 'approved') {
    if (Math.round(Number(p.transaction_amount) * 100) !== dep.cents) {
      console.error(`Valor divergente no depósito ${dep.id}: esperado ${dep.cents} centavos, veio ${p.transaction_amount}`);
      return false;
    }
    return creditDeposit(dep);
  }
  if (['cancelled', 'rejected', 'expired'].includes(p.status) && dep.status === 'pendente') {
    dep.status = 'cancelado';
    persist();
  }
  if (['refunded', 'charged_back'].includes(p.status) && dep.status === 'pago') console.error(`ATENÇÃO: depósito ${dep.id} foi ${p.status} no Mercado Pago depois de creditado.`);
  return false;
}

// Rede de segurança: se o webhook atrasar ou falhar, o próprio saldo confere os PIX pendentes do jogador.
const lastCheck = new Map();
async function reconcile(rec) {
  if (DEMO || !MP_TOKEN) return;
  const now = Date.now();
  if (now - (lastCheck.get(rec.id) || 0) < 4000) return;
  lastCheck.set(rec.id, now);
  const pend = Object.values(db.deposits)
    .filter((d) => d.userId === rec.id && d.status === 'pendente' && d.mpId && now - d.t < 24 * 3600 * 1000)
    .slice(-5);
  for (const d of pend) {
    try {
      await settlePayment(d.mpId);
    } catch (e) {
      console.error('conferência do PIX falhou:', e.message);
    }
  }
}

function creditDeposit(dep) {
  if (dep.status !== 'pendente') return false;
  const r = db.users[dep.userId];
  if (!r) return false;
  dep.status = 'pago';
  dep.paidAt = Date.now();
  r.balance += dep.cents;
  addTx(r, 'Depósito via PIX', dep.cents, 'Concluído');
  persist();
  return true;
}
function holdFor(r, ref) {
  const h = r.holds[ref];
  if (!h) fail(404, 'Depósito da sala não encontrado.');
  return h;
}
function refundHold(r, ref) {
  const h = holdFor(r, ref);
  const back = h.stake + BET_FEE_C;
  r.balance += back;
  delete r.holds[ref];
  addTx(r, 'Estorno · sala cancelada', back);
}

// ---------- grupos (em memória) ----------
const TYPE_NAMES = ['Mid-game', 'Zone', 'Build'];
const parties = new Map(); // id -> party
const partyOf = new Map(); // userId -> partyId
const epics = new Map(); // userId -> ID da Epic
const seen = new Map(); // userId -> último acesso
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const newCode = () => Array.from({ length: 6 }, () => CODE_CHARS[crypto.randomInt(CODE_CHARS.length)]).join('');
const nameOf = (id) => (db.users[id] && db.users[id].name) || 'Jogador';
function noteEpic(id, v) {
  const e = String(v || '').trim();
  if (e.length >= 3 && e.length <= 32) epics.set(id, e);
}
const matches = new Map(Object.entries(db.matches)); // id -> sala compartilhada entre os grupos que foram pareados
const DEP_MS = 3 * 60 * 1000; // prazo para todos depositarem; depois a sala é cancelada e estornada
const qKey = (m) => m.mode + '|' + m.type + '|' + m.stake;
const hasFunds = (id, stake) => Boolean(db.users[id]) && db.users[id].balance >= Math.round(stake * 100) + BET_FEE_C;
// blocos que ficam no mesmo lado; grupo "dividido" tem dois blocos, em lados opostos
function unitsOf(p) {
  const split = p.play === 'split';
  const A = p.members.filter((i) => !split || p.teams[i] !== 'B');
  return split ? [A, p.members.filter((i) => p.teams[i] === 'B')] : [A];
}
const sides = (p, flip) => {
  const u = unitsOf(p);
  return [(flip ? u[1] : u[0]) || [], (flip ? u[0] : u[1]) || []];
};
// procura, na ordem da fila, grupos que completem exatamente os dois times (o mais antigo é obrigatório)
function build(list, i, cap, a, b, picks) {
  if (a === cap && b === cap) return picks;
  if (i >= list.length) return null;
  for (const flip of [false, true]) {
    const [toA, toB] = sides(list[i], flip);
    if (a + toA.length > cap || b + toB.length > cap) continue;
    const r = build(list, i + 1, cap, a + toA.length, b + toB.length, picks.concat([{ p: list[i], flip }]));
    if (r) return r;
  }
  return i > 0 ? build(list, i + 1, cap, a, b, picks) : null;
}
function cancelRoom(m) {
  m.status = 'cancelled';
  m.settled = true;
  for (const x of m.players) {
    const u = db.users[x.id];
    if (u && u.holds[m.id]) refundHold(u, m.id);
  }
  for (const p of parties.values()) if (p.match === m) p.match = null;
  persist();
}
function tickQueue() {
  const now = Date.now();
  const waiting = [...parties.values()].filter((p) => p.match && p.match.status === 'queue');
  for (const p of waiting) if (!p.members.every((id) => hasFunds(id, p.match.stake))) p.match = null; // ficou sem saldo: sai da fila
  const groups = {};
  for (const p of waiting) if (p.match) (groups[qKey(p.match)] = groups[qKey(p.match)] || []).push(p);
  for (const list of Object.values(groups)) {
    list.sort((x, y) => x.match.t - y.match.t);
    while (list.length) {
      const m0 = list[0].match;
      const picks = build(list, 0, m0.mode, 0, 0, []);
      if (!picks) {
        list.shift();
        continue;
      }
      const room = { id: crypto.randomUUID(), status: 'room', mode: m0.mode, type: m0.type, stake: m0.stake, total: m0.mode * 2, players: [], t: now };
      for (const { p, flip } of picks) {
        const [toA, toB] = sides(p, flip);
        toA.forEach((id) => room.players.push({ id, team: 'A' }));
        toB.forEach((id) => room.players.push({ id, team: 'B' }));
        p.match = room;
        list.splice(list.indexOf(p), 1);
      }
      matches.set(room.id, room);
      db.matches[room.id] = room;
      persist();
    }
  }
  for (const m of [...matches.values()]) {
    if (m.status === 'room' && now - m.t > DEP_MS && !m.players.every((x) => db.users[x.id] && db.users[x.id].holds[m.id])) cancelRoom(m);
    if (now - m.t > 7 * 24 * 3600 * 1000) {
      matches.delete(m.id);
      delete db.matches[m.id];
    }
  }
}
function resolveMatch(m, winnerTeam) {
  for (const x of m.players) {
    const u = db.users[x.id];
    const h = u && u.holds[m.id];
    if (!h) continue;
    if (winnerTeam === null) refundHold(u, m.id);
    else {
      if (x.team === winnerTeam) {
        const payout = Math.floor((h.stake * 2 * (100 - FEE_PCT)) / 100);
        u.balance += payout;
        addTx(u, `Prêmio · Fortnite ${m.mode}v${m.mode} (moderação)`, payout);
      }
      delete u.holds[m.id];
    }
  }
  m.settled = true;
  if (winnerTeam === null) m.status = 'cancelled';
  else m.loser = winnerTeam === 'A' ? 'B' : 'A';
}
const foundIn = (m) => Math.min(m.total, [...parties.values()].filter((q) => q.match && q.match.status === 'queue' && qKey(q.match) === qKey(m)).reduce((n, q) => n + q.members.length, 0));
function payWinners(rec, ref, h) {
  const m = matches.get(ref);
  const mine = m && m.players.find((x) => x.id === rec.id);
  if (!mine || m.loser) return;
  m.loser = mine.team;
  m.settled = true;
  const payout = Math.floor((h.stake * 2 * (100 - FEE_PCT)) / 100);
  for (const x of m.players) {
    const u = db.users[x.id];
    if (!u || !u.holds[ref]) continue;
    if (x.team !== mine.team) {
      u.balance += payout;
      addTx(u, `Prêmio · Fortnite ${m.mode}v${m.mode}`, payout);
    }
    delete u.holds[ref];
  }
}
function partyView(userId) {
  tickQueue();
  const p = parties.get(partyOf.get(userId));
  const invites = [];
  for (const q of parties.values()) {
    const iv = q.invites[userId];
    if (iv && Date.now() - iv.t < 10 * 60 * 1000) invites.push({ partyId: q.id, from: nameOf(q.leader) });
  }
  if (!p) return { party: null, invites };
  const m = p.match;
  return {
    invites,
    party: {
      id: p.id,
      code: p.code,
      leader: p.leader,
      play: p.play,
      members: p.members.map((id) => ({
        id,
        name: nameOf(id),
        team: p.teams[id] || 'A',
        epic: epics.get(id) || '',
        dep: Boolean(m && m.status === 'room' && db.users[id] && db.users[id].holds[m.id]),
      })),
      invites: Object.keys(p.invites).map((id) => ({ id, name: nameOf(id) })),
      match: m && {
        id: m.id, status: m.status, mode: m.mode, type: m.type, stake: m.stake, total: m.total, loser: m.loser || null,
        found: m.status === 'queue' ? foundIn(m) : m.total,
        players: (m.players || []).map((x) => ({ id: x.id, name: nameOf(x.id), team: x.team, epic: epics.get(x.id) || '', dep: Boolean(db.users[x.id] && db.users[x.id].holds[m.id]) })),
      },
    },
  };
}
function leaveParty(userId) {
  const p = parties.get(partyOf.get(userId));
  partyOf.delete(userId);
  if (!p) return;
  p.members = p.members.filter((id) => id !== userId);
  delete p.teams[userId];
  if (p.match && p.match.status === 'queue') p.match = null;
  if (!p.members.length) return void parties.delete(p.id);
  if (p.leader === userId) p.leader = p.members[0];
}
function myParty(userId) {
  const p = parties.get(partyOf.get(userId));
  if (!p) fail(404, 'Você não está em um grupo.');
  return p;
}
function leaderParty(userId) {
  const p = myParty(userId);
  if (p.leader !== userId) fail(403, 'Só o líder do grupo pode fazer isso.');
  return p;
}
function joinParty(p, userId) {
  if (partyOf.has(userId)) fail(409, 'Você já está em um grupo. Saia dele antes.');
  if (p.match) fail(409, 'O grupo está em uma partida.');
  if (p.members.length >= 4) fail(409, 'O grupo está cheio (máximo 4).');
  assignTeam(p, userId);
  p.members.push(userId);
  partyOf.set(userId, p.id);
  delete p.invites[userId];
}
// novo membro entra no time com menos gente (usado quando o grupo joga dividido em dois times)
function assignTeam(p, id) {
  const a = p.members.filter((m) => p.teams[m] === 'A').length;
  const b = p.members.filter((m) => p.teams[m] === 'B').length;
  p.teams[id] = a <= b ? 'A' : 'B';
}
function prune(userId) {
  const p = parties.get(partyOf.get(userId));
  if (!p || p.match) return;
  for (const id of p.members.slice()) if (id !== userId && Date.now() - (seen.get(id) || 0) > 120000) leaveParty(id);
}

// ---------- painel admin ----------
function adminOnly(user) {
  // quem não é admin recebe 404, como se a rota não existisse
  if (!ADMINS.has(String(user.id))) fail(404, 'Rota inexistente.');
}
function userLabel(id) {
  const u = db.users[id] || {};
  return { id, name: u.name || '?', username: u.username || '?' };
}
function adminWithdrawal(w) {
  const u = db.users[w.userId];
  return { id: w.id, t: w.t, amount: w.cents / 100, key: w.key, status: w.status, doneAt: w.doneAt || null, note: w.note || '', user: userLabel(w.userId), balance: u ? u.balance / 100 : 0 };
}
function settleWithdrawal(user, body, status) {
  adminOnly(user);
  const w = db.withdrawals[String(body.id)];
  if (!w) fail(404, 'Saque não encontrado.');
  if (w.status !== 'pendente') fail(409, 'Esse saque já foi processado.');
  const r = db.users[w.userId];
  const note = String(body.note || '').trim().slice(0, 200);
  w.status = status;
  w.doneAt = Date.now();
  w.by = user.id;
  if (note) w.note = note;
  // linha do extrato do jogador (saques antigos não têm "ref": acha pelo valor)
  const line = r && (r.tx.find((t) => t.ref === w.id) || r.tx.find((t) => !t.ref && t.label === 'Saque via PIX' && t.amt === -w.cents && t.st === 'Em processamento'));
  if (status === 'pago') {
    if (line) line.st = 'Concluído';
  } else if (r) {
    r.balance += w.cents;
    if (line) line.st = 'Recusado';
    addTx(r, 'Estorno · saque recusado', w.cents, 'Concluído', w.id + ':estorno');
  }
  persist();
  console.log(`SAQUE ${status.toUpperCase()} ${w.id} por admin ${user.id}: R$ ${(w.cents / 100).toFixed(2)} (${w.userId})`);
  return { ok: true };
}

// ---------- contestações (provas enviadas pelos jogadores) ----------
const EVID_DIR = path.join(DATA_DIR, 'evidence');
const EVID_MAX = 100 * 1024 * 1024; // 100 MB por arquivo
const EVID_FILES = 5;
const EVID_TYPES = {
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp',
  mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', mkv: 'video/x-matroska', avi: 'video/x-msvideo',
  replay: 'application/octet-stream',
};
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function adminDispute(d) {
  return {
    id: d.id, t: d.t, ref: d.ref, reason: d.reason, desc: d.desc, match: d.match, status: d.status,
    note: d.note || '', doneAt: d.doneAt || null, user: userLabel(d.userId),
    files: d.files.map((f) => ({ id: f.id, name: f.name, size: f.size, type: f.type, url: `/api/admin/evidence/${d.id}/${f.id}` })),
  };
}
function adminDisputes() {
  const all = Object.values(db.disputes);
  return {
    open: all.filter((d) => d.status === 'aberta').sort((a, b) => a.t - b.t).map(adminDispute),
    done: all.filter((d) => d.status !== 'aberta').sort((a, b) => (b.doneAt || b.t) - (a.doneAt || a.t)).slice(0, 30).map(adminDispute),
  };
}

const routes = {
  'GET /api/admin/summary': ({ user }) => {
    adminOnly(user);
    const users = Object.values(db.users);
    const ws = Object.values(db.withdrawals);
    const deps = Object.values(db.deposits);
    const total = (arr) => arr.reduce((a, x) => a + x.cents, 0) / 100;
    const pend = ws.filter((w) => w.status === 'pendente').sort((a, b) => a.t - b.t);
    return {
      stats: {
        pendingCount: pend.length,
        pendingTotal: total(pend),
        withdrawnTotal: total(ws.filter((w) => w.status === 'pago')),
        depositedTotal: total(deps.filter((d) => d.status === 'pago')),
        playersBalance: users.reduce((a, u) => a + u.balance, 0) / 100,
        held: users.reduce((a, u) => a + Object.values(u.holds || {}).reduce((x, h) => x + h.stake, 0), 0) / 100,
        players: users.length,
        disputesOpen: Object.values(db.disputes).filter((d) => d.status === 'aberta').length,
      },
      disputes: adminDisputes(),
      pending: pend.map(adminWithdrawal),
      history: ws.filter((w) => w.status !== 'pendente').sort((a, b) => (b.doneAt || b.t) - (a.doneAt || a.t)).slice(0, 100).map(adminWithdrawal),
      deposits: deps.sort((a, b) => b.t - a.t).slice(0, 50).map((d) => ({ id: d.id, t: d.t, paidAt: d.paidAt || null, amount: d.cents / 100, status: d.status, user: userLabel(d.userId) })),
    };
  },
  'POST /api/admin/withdraw/paid': ({ user, body }) => settleWithdrawal(user, body, 'pago'),
  'POST /api/admin/withdraw/reject': ({ user, body }) => settleWithdrawal(user, body, 'recusado'),
  'POST /api/admin/dispute/analyzed': ({ user, body }) => {
    adminOnly(user);
    const d = db.disputes[String(body.id)];
    if (!d) fail(404, 'Contestação não encontrada.');
    if (d.status !== 'aberta') fail(409, 'Essa contestação já foi analisada.');
    d.status = 'analisada';
    d.doneAt = Date.now();
    d.by = user.id;
    const note = String(body.note || '').trim().slice(0, 300);
    if (note) d.note = note;
    persist();
    return { ok: true };
  },
  'POST /api/admin/dispute/resolve': ({ user, body }) => {
    adminOnly(user);
    const d = db.disputes[String(body.id)];
    if (!d) fail(404, 'Contestação não encontrada.');
    if (d.status !== 'aberta') fail(409, 'Essa contestação já foi analisada.');
    const m = matches.get(d.ref);
    if (!m) fail(404, 'A sala dessa contestação não existe mais. Use "Marcar como analisada" e acerte o saldo manualmente.');
    if (m.settled) fail(409, 'A sala já foi liquidada.');
    const mine = m.players.find((x) => x.id === d.userId);
    if (!mine) fail(409, 'O autor da contestação não está nessa sala.');
    const other = mine.team === 'A' ? 'B' : 'A';
    const winner = { contestant: mine.team, opponent: other, refund: null }[body.decision];
    if (winner === undefined) fail(400, 'Decisão inválida.');
    resolveMatch(m, winner);
    d.status = 'analisada';
    d.doneAt = Date.now();
    d.by = user.id;
    d.note = ({ contestant: 'Decidido a favor de quem contestou. ', opponent: 'Decidido a favor do adversário. ', refund: 'Todos estornados. ' }[body.decision] + String(body.note || '').trim()).slice(0, 300);
    persist();
    return { ok: true };
  },
  'POST /api/dispute/create': ({ user, body }) => {
    const ref = String(body.ref || '');
    if (!/^[\w-]{1,40}$/.test(ref)) fail(400, 'Referência inválida.');
    const desc = String(body.desc || '').trim().slice(0, 800);
    if (desc.length < 10) fail(400, 'Descreva o que aconteceu em pelo menos 10 caracteres.');
    const mine = Object.values(db.disputes).filter((x) => x.userId === user.id);
    if (mine.some((x) => x.ref === ref)) fail(409, 'Você já contestou esta partida.');
    if (mine.filter((x) => Date.now() - x.t < 24 * 3600 * 1000).length >= 10) fail(429, 'Muitas contestações hoje.');
    const m = body.match && typeof body.match === 'object' ? body.match : {};
    const str = (v, n) => String(v == null ? '' : v).slice(0, n);
    const d = {
      id: crypto.randomUUID(), userId: user.id, ref, reason: str(body.reason, 120), desc, files: [], status: 'aberta', t: Date.now(),
      match: {
        mode: Number(m.mode) || 0, type: str(m.type, 20), stake: Number(m.stake) || 0, claimedBy: str(m.claimedBy, 40),
        opponents: (Array.isArray(m.opponents) ? m.opponents : []).slice(0, 4).map((x) => str(x, 40)),
      },
    };
    db.disputes[d.id] = d;
    persist();
    return { id: d.id };
  },

  'GET /api/wallet': async ({ rec }) => {
    await reconcile(rec);
    return walletView(rec);
  },

  'POST /api/wallet/deposit': async ({ rec, body }) => {
    const c = cents(body.amount);
    if (!(c >= 1 && c <= 500000)) fail(400, 'Valor inválido (de R$ 0,01 a R$ 5.000,00).');
    const abertos = Object.values(db.deposits).filter((d) => d.userId === rec.id && d.status === 'pendente' && Date.now() - d.t < 24 * 3600 * 1000).length;
    if (abertos >= 20) fail(429, 'Muitos depósitos pendentes.');
    const dep = { id: crypto.randomUUID(), userId: rec.id, cents: c, status: 'pendente', t: Date.now() };
    // cria o PIX primeiro: se o Mercado Pago recusar, nada fica salvo
    const pix = DEMO ? null : await createPixCharge(dep);
    db.deposits[dep.id] = dep;
    persist();
    return { id: dep.id, amount: c / 100, demo: DEMO, pix };
  },
  'POST /api/dev/deposit-confirm': ({ rec, body }) => {
    if (!DEMO) fail(404, 'Não encontrado.');
    const dep = db.deposits[String(body.id)];
    if (!dep || dep.userId !== rec.id) fail(404, 'Depósito não encontrado.');
    creditDeposit(dep);
    return walletView(rec);
  },
  'POST /api/wallet/withdraw': ({ rec, body }) => {
    const c = cents(body.amount);
    const key = String(body.key || '').trim();
    if (!(c >= MIN_WD_C)) fail(400, 'O saque mínimo é R$ 20,00.');
    if (c > rec.balance) fail(402, 'Saldo insuficiente.');
    if (key.length < 5 || key.length > 140) fail(400, 'Chave PIX inválida.');
    rec.balance -= c;
    const w = { id: crypto.randomUUID(), userId: rec.id, cents: c, key, status: 'pendente', t: Date.now() };
    db.withdrawals[w.id] = w;
    addTx(rec, 'Saque via PIX', -c, 'Em processamento', w.id);
    persist();
    console.log(`SAQUE pendente ${w.id}: ${rec.username} (${rec.id}) R$ ${(c / 100).toFixed(2)} chave ${key}`);
    return walletView(rec);
  },

  'POST /api/match/hold': ({ rec, body }) => {
    const ref = String(body.ref || '');
    if (!/^[\w-]{1,40}$/.test(ref)) fail(400, 'Referência inválida.');
    const mode = Number(body.mode);
    if (![1, 2, 3, 4].includes(mode)) fail(400, 'Formato inválido.');
    const stake = cents(body.stake);
    if (!(stake >= 100 && stake <= 100000)) fail(400, 'Aposta inválida (R$ 1,00 a R$ 1.000,00).');
    const room = matches.get(ref);
    if (!room || room.status !== 'room' || !room.players.some((x) => x.id === rec.id)) fail(404, 'Sala não encontrada.');
    if (room.mode !== mode || cents(room.stake) !== stake) fail(400, 'Aposta diferente da sala.');
    if (rec.holds[ref]) fail(409, 'Você já depositou nesta sala.');
    if (rec.balance < stake + BET_FEE_C) fail(402, 'Saldo insuficiente.');
    rec.balance -= stake + BET_FEE_C;
    rec.holds[ref] = { stake, mode, t: Date.now() };
    addTx(rec, `Aposta retida · Fortnite ${mode}v${mode}`, -stake, 'Retido');
    addTx(rec, 'Taxa de depósito', -BET_FEE_C);
    persist();
    return walletView(rec);
  },
  'POST /api/match/refund': ({ rec, body }) => {
    refundHold(rec, String(body.ref || ''));
    persist();
    return walletView(rec);
  },
  'POST /api/match/refund-stale': ({ rec }) => {
    // Salas ainda vivem no navegador: ao recarregar a página, depósitos retidos voltam para o saldo.
    const refs = Object.keys(rec.holds).filter((ref) => !matches.has(ref));
    refs.forEach((ref) => refundHold(rec, ref));
    if (refs.length) persist();
    return { ...walletView(rec), refunded: refs.length };
  },
  'POST /api/match/settle': ({ rec, body }) => {
    const ref = String(body.ref || '');
    const h = holdFor(rec, ref);
    if (body.outcome === 'win') {
      if (!DEMO) fail(501, 'Resultados reais dependem do matchmaking e da moderação, ainda não implementados.');
      const payout = Math.floor((h.stake * 2 * (100 - FEE_PCT)) / 100);
      rec.balance += payout;
      addTx(rec, `Prêmio · Fortnite ${h.mode}v${h.mode}`, payout);
    } else if (body.outcome !== 'lose') fail(400, 'Resultado inválido.');
    else payWinners(rec, ref, h);
    delete rec.holds[ref];
    persist();
    return walletView(rec);
  },

  'GET /api/party': ({ user }) => {
    seen.set(user.id, Date.now());
    prune(user.id);
    return partyView(user.id);
  },
  'POST /api/party/create': ({ user, body }) => {
    if (partyOf.has(user.id)) fail(409, 'Você já está em um grupo.');
    noteEpic(user.id, body.epic);
    const p = { id: crypto.randomUUID(), code: newCode(), leader: user.id, members: [user.id], invites: {}, match: null, play: 'together', teams: { [user.id]: 'A' } };
    parties.set(p.id, p);
    partyOf.set(user.id, p.id);
    return partyView(user.id);
  },
  'POST /api/party/invite': ({ user, body }) => {
    const p = leaderParty(user.id);
    const uname = String(body.username || '').trim().replace(/^@/, '').toLowerCase();
    if (uname.length < 2) fail(400, 'Informe o usuário do Discord.');
    const target = Object.values(db.users).find((u) => (u.username || '').toLowerCase() === uname || (u.name || '').toLowerCase() === uname);
    if (!target) fail(404, 'Jogador não encontrado. Ele precisa ter entrado no TOKENS.GG ao menos uma vez.');
    if (target.id === user.id) fail(400, 'Você não pode convidar a si mesmo.');
    if (partyOf.has(target.id)) fail(409, 'Esse jogador já está em um grupo.');
    if (p.members.length >= 4) fail(409, 'O grupo está cheio (máximo 4).');
    if (Object.keys(p.invites).length >= 8) fail(429, 'Muitos convites pendentes.');
    p.invites[target.id] = { t: Date.now() };
    return partyView(user.id);
  },
  'POST /api/party/accept': ({ user, body }) => {
    const p = parties.get(String(body.partyId));
    if (!p || !p.invites[user.id]) fail(404, 'Convite não encontrado ou expirado.');
    noteEpic(user.id, body.epic);
    joinParty(p, user.id);
    return partyView(user.id);
  },
  'POST /api/party/decline': ({ user, body }) => {
    const p = parties.get(String(body.partyId));
    if (p) delete p.invites[user.id];
    return partyView(user.id);
  },
  'POST /api/party/join': ({ user, body }) => {
    const code = String(body.code || '').trim().toUpperCase();
    const p = [...parties.values()].find((q) => q.code === code);
    if (!code || !p) fail(404, 'Código de grupo inválido.');
    noteEpic(user.id, body.epic);
    joinParty(p, user.id);
    return partyView(user.id);
  },
  'POST /api/party/leave': ({ user }) => {
    leaveParty(user.id);
    return partyView(user.id);
  },
  'POST /api/party/kick': ({ user, body }) => {
    const p = leaderParty(user.id);
    const id = String(body.userId);
    if (id === user.id || !p.members.includes(id)) fail(400, 'Jogador inválido.');
    if (p.match) fail(409, 'O grupo está em uma partida.');
    leaveParty(id);
    return partyView(user.id);
  },
  'POST /api/party/epic': ({ user, body }) => {
    noteEpic(user.id, body.epic);
    return partyView(user.id);
  },
  'POST /api/party/queue': ({ user, body }) => {
    const p = leaderParty(user.id);
    if (p.match) fail(409, 'O grupo já está em uma fila ou partida.');
    const mode = Number(body.mode);
    const stake = Number(body.stake);
    if (![1, 2, 3, 4].includes(mode) || !TYPE_NAMES.includes(body.type) || !(stake >= 1 && stake <= 1000)) fail(400, 'Configuração inválida.');
    const split = p.play === 'split';
    const teams = {};
    p.members.forEach((id) => (teams[id] = split ? p.teams[id] || 'A' : 'A'));
    const nA = p.members.filter((id) => teams[id] === 'A').length;
    const nB = p.members.length - nA;
    if (split) {
      if (p.members.length < 2) fail(409, 'Para dividir o grupo em dois times são necessários ao menos 2 jogadores.');
      if (!nA || !nB) fail(409, 'Cada time precisa de ao menos 1 jogador do grupo.');
      if (Math.max(nA, nB) > mode) fail(409, `Um time tem ${Math.max(nA, nB)} jogadores e não cabe em ${mode}v${mode}. Escolha um formato maior ou reorganize os times.`);
    } else if (p.members.length > mode) {
      fail(409, `O grupo tem ${p.members.length} jogadores: escolha ${p.members.length}v${p.members.length} ou maior.`);
    }
    const poor = p.members.find((id) => !hasFunds(id, stake));
    if (poor) fail(402, poor === user.id ? `Saldo insuficiente. Você precisa de R$ ${(stake + BET_FEE_C / 100).toFixed(2).replace('.', ',')} (aposta + taxa de depósito).` : `${nameOf(poor)} não tem saldo para essa aposta.`);
    p.match = { id: crypto.randomUUID(), status: 'queue', mode, type: body.type, stake, total: mode * 2, t: Date.now() };
    return partyView(user.id);
  },
  'POST /api/party/play': ({ user, body }) => {
    const p = leaderParty(user.id);
    if (p.match) fail(409, 'O grupo está em uma fila ou partida.');
    if (!['together', 'split'].includes(body.play)) fail(400, 'Modo inválido.');
    p.play = body.play;
    return partyView(user.id);
  },
  'POST /api/party/team': ({ user, body }) => {
    const p = leaderParty(user.id);
    if (p.match) fail(409, 'O grupo está em uma fila ou partida.');
    const id = String(body.userId);
    if (!p.members.includes(id)) fail(400, 'Jogador inválido.');
    p.teams[id] = p.teams[id] === 'B' ? 'A' : 'B';
    return partyView(user.id);
  },
  'POST /api/party/queue/cancel': ({ user }) => {
    const p = leaderParty(user.id);
    if (p.match && p.match.status === 'queue') p.match = null;
    return partyView(user.id);
  },
  'POST /api/party/match/close': ({ user }) => {
    leaderParty(user.id).match = null;
    return partyView(user.id);
  },
};

function checkOrigin(req) {
  const o = req.headers.origin;
  if (!o) fail(403, 'Origem ausente.');
  let host;
  try {
    host = new URL(o).host;
  } catch {
    fail(403, 'Origem inválida.');
  }
  const ok = [req.headers.host, req.headers['x-forwarded-host'], new URL(env.DISCORD_REDIRECT_URI).host];
  if (!ok.includes(host)) fail(403, 'Origem inválida.');
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const chunks = [];
    req.on('data', (c) => {
      n += c.length;
      if (n > 20000) {
        reject(new HttpError(413, 'Corpo grande demais.'));
        return req.destroy();
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {});
      } catch {
        reject(new HttpError(400, 'JSON inválido.'));
      }
    });
    req.on('error', reject);
  });
}
async function handleApi(req, res, url) {
  const user = currentUser(req);
  if (!user) fail(401, 'não autenticado');
  let body = {};
  if (req.method === 'POST') {
    checkOrigin(req);
    body = await readBody(req);
    if (!body || typeof body !== 'object') fail(400, 'Corpo inválido.');
  }
  const h = routes[req.method + ' ' + url.pathname];
  if (!h) fail(404, 'Rota inexistente.');
  const rec = db.users[user.id] || upsertUser(user);
  return json(res, 200, await h({ user, rec, body }));
}
// ---------- webhook do Mercado Pago ----------
function checkMpSignature(req, url, dataId) {
  const parts = {};
  String(req.headers['x-signature'] || '').split(',').forEach((s) => {
    const i = s.indexOf('=');
    if (i > 0) parts[s.slice(0, i).trim()] = s.slice(i + 1).trim();
  });
  if (!parts.ts || !parts.v1) return false;
  const id = String(url.searchParams.get('data.id') || dataId).toLowerCase();
  const manifest = `id:${id};request-id:${req.headers['x-request-id'] || ''};ts:${parts.ts};`;
  const mine = Buffer.from(crypto.createHmac('sha256', MP_SECRET).update(manifest).digest('hex'));
  const got = Buffer.from(parts.v1);
  return mine.length === got.length && crypto.timingSafeEqual(mine, got);
}
async function handleWebhook(req, res, url) {
  let body = {};
  try {
    body = await readBody(req);
  } catch {}
  const q = url.searchParams;
  const dataId = String((body && body.data && body.data.id) || q.get('data.id') || (q.get('topic') === 'payment' ? q.get('id') : '') || '');
  if (MP_SECRET && !checkMpSignature(req, url, dataId)) fail(401, 'assinatura inválida');
  if (dataId) {
    try {
      const ok = await settlePayment(dataId);
      if (ok) console.log(`PIX ${dataId} confirmado e creditado.`);
    } catch (e) {
      console.error('erro no webhook:', e.message);
      return json(res, 500, { error: 'erro interno' }); // o Mercado Pago tenta de novo mais tarde
    }
  }
  return json(res, 200, { ok: true });
}

// Recebe UM arquivo de prova por requisição (corpo = bytes do arquivo), gravando direto no disco.
async function handleUpload(req, res, url) {
  res.setHeader('Connection', 'close');
  const user = currentUser(req);
  if (!user) fail(401, 'não autenticado');
  checkOrigin(req);
  const d = db.disputes[String(url.searchParams.get('id'))];
  if (!d || d.userId !== user.id) fail(404, 'Contestação não encontrada.');
  if (d.files.length >= EVID_FILES) fail(409, `Limite de ${EVID_FILES} arquivos por contestação.`);
  if (Date.now() - d.t > 30 * 60 * 1000) fail(409, 'O prazo para anexar arquivos terminou.');
  const name = String(url.searchParams.get('name') || 'arquivo').replace(/[^\w.\- ]/g, '_').slice(0, 80);
  const ext = path.extname(name).slice(1).toLowerCase();
  if (!EVID_TYPES[ext]) fail(415, 'Tipo de arquivo não permitido. Envie imagem, vídeo ou .replay.');
  const len = Number(req.headers['content-length']);
  if (!Number.isFinite(len) || len <= 0) fail(411, 'Tamanho do arquivo ausente.');
  if (len > EVID_MAX) fail(413, 'Arquivo grande demais (máximo 100 MB).');
  fs.mkdirSync(EVID_DIR, { recursive: true });
  const fid = crypto.randomUUID();
  const file = path.join(EVID_DIR, fid + '.' + ext);
  try {
    await pipeline(req, fs.createWriteStream(file));
  } catch {
    try {
      fs.unlinkSync(file);
    } catch {}
    fail(400, 'Envio interrompido. Tente de novo.');
  }
  d.files.push({ id: fid, name, ext, size: len, type: EVID_TYPES[ext] });
  persist();
  res.removeHeader('Connection');
  return json(res, 200, { ok: true, files: d.files.length });
}
// Entrega uma prova só para administradores (com suporte a "Range" para o vídeo poder avançar).
function handleEvidence(req, res, url) {
  const user = currentUser(req);
  if (!user) fail(401, 'não autenticado');
  adminOnly(user);
  const [, , , , did, fid] = url.pathname.split('/');
  const d = UUID_RE.test(did || '') && db.disputes[did];
  const f = d && UUID_RE.test(fid || '') && d.files.find((x) => x.id === fid);
  if (!f) fail(404, 'Arquivo não encontrado.');
  const file = path.join(EVID_DIR, f.id + '.' + f.ext);
  let size;
  try {
    size = fs.statSync(file).size;
  } catch {
    fail(404, 'Arquivo não encontrado no disco.');
  }
  let start = 0;
  let end = size - 1;
  let status = 200;
  const hdr = {
    'Content-Type': f.type,
    'Accept-Ranges': 'bytes',
    'Cache-Control': 'private, no-store',
    'Content-Security-Policy': "default-src 'none'; sandbox",
    'Content-Disposition': `${f.type === 'application/octet-stream' ? 'attachment' : 'inline'}; filename="${f.name.replace(/"/g, '')}"`,
  };
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  if (m && (m[1] || m[2])) {
    if (m[1] === '') start = Math.max(0, size - Number(m[2]));
    else {
      start = Number(m[1]);
      if (m[2] !== '') end = Math.min(end, Number(m[2]));
    }
    if (start > end || start >= size) {
      res.writeHead(416, { 'Content-Range': `bytes */${size}` });
      return res.end();
    }
    status = 206;
    hdr['Content-Range'] = `bytes ${start}-${end}/${size}`;
  }
  hdr['Content-Length'] = end - start + 1;
  res.writeHead(status, hdr);
  if (req.method === 'HEAD') return res.end();
  const rs = fs.createReadStream(file, { start, end });
  rs.on('error', () => res.destroy());
  rs.pipe(res);
}

// ---------- servidor ----------
const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname === '/auth/discord' && req.method === 'GET') return startAuth(req, res);
    if (url.pathname === '/auth/discord/callback' && req.method === 'GET') return await finishAuth(req, res, url);
    if (url.pathname === '/webhooks/pix' && req.method === 'POST') return await handleWebhook(req, res, url);
    if (url.pathname === '/api/dispute/upload' && req.method === 'POST') return await handleUpload(req, res, url);
    if (url.pathname.startsWith('/api/admin/evidence/') && (req.method === 'GET' || req.method === 'HEAD')) return handleEvidence(req, res, url);
    if (url.pathname.startsWith('/api/') && url.pathname !== '/api/me') return await handleApi(req, res, url);
    if (url.pathname === '/auth/logout' && req.method === 'POST') {
      const who = currentUser(req);
      if (who) leaveParty(who.id);
      setCookie(res, 'tk_session', '', 0);
      res.writeHead(204);
      return res.end();
    }
    if (url.pathname === '/api/me' && req.method === 'GET') {
      const user = currentUser(req);
      return user ? json(res, 200, { user: { ...user, admin: ADMINS.has(String(user.id)) } }) : json(res, 401, { error: 'não autenticado' });
    }
    if (req.method === 'GET' || req.method === 'HEAD') return serveStatic(req, res, url.pathname);
    res.writeHead(405);
    res.end('Método não permitido');
  } catch (e) {
    if (e instanceof HttpError) return json(res, e.status, { error: e.message });
    console.error('erro:', e.message);
    if (url.pathname.startsWith('/auth/')) return redirect(res, '/?login=erro');
    json(res, 500, { error: 'erro interno' });
  }
});

server.requestTimeout = 15 * 60 * 1000; // uploads de vídeo em conexão lenta
server.listen(PORT, () => console.log(`TOKENS.GG em http://localhost:${PORT}`));
