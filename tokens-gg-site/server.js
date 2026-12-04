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
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
    res.end(req.method === 'HEAD' ? undefined : buf);
  });
}

// ---------- armazenamento (arquivo JSON, ok para começar; troque por Postgres/SQLite ao crescer) ----------
const DEMO = env.DEMO === '1' && !PROD; // só para testes locais (PIX falso); nunca liga em produção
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
// aceita aspas, espaços, vírgulas, ponto e vírgula ou texto junto: só os números contam
const ADMINS = new Set(String(env.ADMIN_IDS || '').match(/\d{5,25}/g) || []);
if (!ADMINS.size) console.error('AVISO: ADMIN_IDS vazio. O painel /admin.html fica desativado.');
let PUBLIC_ORIGIN = '';
try {
  PUBLIC_ORIGIN = new URL(env.DISCORD_REDIRECT_URI).origin;
} catch {}
if (!DEMO && !MP_TOKEN) console.error('AVISO: MP_ACCESS_TOKEN não definido. Depósitos por PIX vão falhar.');
let db = { users: {}, deposits: {}, withdrawals: {}, disputes: {}, rooms: {} };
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
// ---------- grupos, fila e salas (jogadores reais) ----------
const TYPE_NAMES = ['Mid-game', 'Zone', 'Build'];
const INVITE_TIMEOUT_MS = Number(env.INVITE_TIMEOUT_MS) || 20 * 60 * 1000; // ninguém iniciou a partida: estorna
const CLAIM_TIMEOUT_MS = Number(env.CLAIM_TIMEOUT_MS) || 30 * 60 * 1000; // adversário não respondeu: vai para a moderação
const PLAY_TIMEOUT_MS = Number(env.PLAY_TIMEOUT_MS) || 3 * 3600 * 1000; // ninguém informou o resultado: moderação
const TICKET_STALE_MS = Number(env.TICKET_STALE_MS) || 60 * 1000; // sumiu da fila (aba fechada): tira da fila
const TICK_MS = Number(env.TICK_MS) || 3000;
const parties = new Map(); // id -> grupo
const partyOf = new Map(); // userId -> id do grupo
const seen = new Map(); // userId -> último acesso
const queues = new Map(); // "formato|tipo|aposta" -> [tickets]
const ticketOf = new Map(); // userId -> ticket na fila
const userRoom = new Map(); // userId -> id da sala (fica até a pessoa sair de uma sala encerrada)
const notices = new Map(); // userId -> avisos para mostrar na tela
const lastChat = new Map();
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const newCode = () => Array.from({ length: 6 }, () => CODE_CHARS[crypto.randomInt(CODE_CHARS.length)]).join('');
const nameOf = (id) => (db.users[id] && db.users[id].name) || 'Jogador';
const epicOf = (id) => (db.users[id] && db.users[id].epic) || '';
const label = (p) => p.epic || nameOf(p.id);
const money = (c) => (c / 100).toLocaleString('pt-BR', { style: 'currency', currency: 'BRL' });
const prizeOf = (stake) => Math.floor((stake * 2 * (100 - FEE_PCT)) / 100); // por vencedor (centavos)
function noteEpic(id, v) {
  const e = String(v || '').trim();
  if (e.length >= 3 && e.length <= 32 && db.users[id] && db.users[id].epic !== e) {
    db.users[id].epic = e;
    persist();
  }
}
function notify(id, text) {
  notices.set(id, (notices.get(id) || []).concat(text).slice(-3));
}
function activeRoom(userId) {
  const r = db.rooms[userRoom.get(userId)];
  return r && r.phase !== 'done' ? r : null;
}
function cancelBlocked(id) {
  const now = Date.now();
  const recent = ((db.users[id] && db.users[id].cancels) || []).filter((t) => now - t < 3600 * 1000);
  return recent.length >= 3 && now - recent[recent.length - 1] < 15 * 60 * 1000;
}

// ----- fila -----
function removeTicket(t) {
  const q = queues.get(t.key);
  if (q) {
    const i = q.indexOf(t);
    if (i >= 0) q.splice(i, 1);
    if (!q.length) queues.delete(t.key);
  }
  t.users.forEach((id) => {
    if (ticketOf.get(id) === t) ticketOf.delete(id);
  });
}
// Acha dois times de exatamente "mode" jogadores juntando tickets (um grupo nunca é separado).
// Prefere o ticket mais antigo; se ele não encaixa, tenta o próximo.
function findMatch(ts, mode) {
  const n = ts.length;
  for (let first = 0; first < n; first++) {
    const asg = new Array(n).fill(0);
    const go = (i, a, b) => {
      if (i > first && a === mode && b === mode) return true;
      if (i >= n) return false;
      const s = ts[i].size;
      if (i === first) {
        if (a + s > mode) return false;
        asg[i] = 1;
        if (go(i + 1, a + s, b)) return true;
        asg[i] = 0;
        return false;
      }
      if (a + s <= mode) {
        asg[i] = 1;
        if (go(i + 1, a + s, b)) return true;
      }
      if (b + s <= mode) {
        asg[i] = 2;
        if (go(i + 1, a, b + s)) return true;
      }
      asg[i] = 0;
      return go(i + 1, a, b);
    };
    if (go(0, 0, 0)) return { A: ts.filter((_, i) => asg[i] === 1), B: ts.filter((_, i) => asg[i] === 2) };
  }
  return null;
}
function tryMatch(key) {
  for (let guard = 0; guard < 25; guard++) {
    const q = queues.get(key);
    if (!q || !q.length) return;
    const head = q[0];
    const m = findMatch(q.slice(0, 10), head.mode);
    if (!m) return;
    const res = createRoom(m.A.flatMap((t) => t.users), m.B.flatMap((t) => t.users), head.mode, head.type, head.stake);
    const all = [...m.A, ...m.B];
    if (res.lack) {
      // alguém gastou o saldo enquanto esperava: sai da fila e os outros seguem
      const bad = all.find((t) => t.users.includes(res.lack));
      removeTicket(bad);
      bad.users.forEach((id) => notify(id, 'Você saiu da fila: saldo insuficiente para a aposta.'));
      continue;
    }
    all.forEach(removeTicket);
  }
}

// ----- salas -----
function roomMsg(r, text, who, uid) {
  r.msgs.push({ t: Date.now(), sys: !who, who: who || '', uid: uid || '', text });
  if (r.msgs.length > 300) r.msgs.splice(0, r.msgs.length - 300);
}
// A aposta (e a taxa de depósito) de TODOS é retida do saldo no momento em que a partida é encontrada.
function createRoom(A, B, mode, type, stake) {
  const ids = [...A, ...B];
  const lack = ids.find((id) => !db.users[id] || db.users[id].balance < stake + BET_FEE_C);
  if (lack) return { lack };
  const r = {
    id: crypto.randomUUID(), mode, type, stake, phase: 'invite', t: Date.now(), msgs: [], claim: null, outcome: null,
    players: ids.map((id) => ({ id, team: A.includes(id) ? 'A' : 'B', epic: epicOf(id), ready: false })),
  };
  for (const id of ids) {
    const u = db.users[id];
    u.balance -= stake + BET_FEE_C;
    u.holds[r.id] = { stake, mode, t: r.t };
    addTx(u, `Aposta retida · Fortnite ${mode}v${mode}`, -stake, 'Retido', r.id);
    addTx(u, 'Taxa de depósito', -BET_FEE_C);
    userRoom.set(id, r.id);
    ticketOf.delete(id);
  }
  db.rooms[r.id] = r;
  roomMsg(r, `Partida encontrada! A aposta de ${money(stake)} (mais a taxa de ${money(BET_FEE_C)}) de cada jogador foi retida do saldo. Adicionem-se pelo ID da Epic, criem a partida no jogo e cada um marca "Estou no jogo".`);
  persist();
  return { room: r };
}
function settleRoom(r, result, by) {
  if (r.phase === 'done') return;
  const prize = prizeOf(r.stake);
  let paid = 0;
  let held = 0;
  for (const p of r.players) {
    const u = db.users[p.id];
    const h = u && u.holds[r.id];
    if (!h) continue;
    delete u.holds[r.id];
    held += h.stake;
    const line = u.tx.find((t) => t.ref === r.id);
    if (result === 'refund') {
      const back = h.stake + BET_FEE_C;
      u.balance += back;
      if (line) line.st = 'Estornado';
      addTx(u, 'Estorno · partida anulada', back, 'Concluído', r.id + ':r');
    } else if (p.team === result) {
      u.balance += prize;
      paid += prize;
      if (line) line.st = 'Concluído';
      addTx(u, `Prêmio · Fortnite ${r.mode}v${r.mode}`, prize, 'Concluído', r.id + ':p');
    } else if (line) line.st = 'Perdida';
  }
  r.phase = 'done';
  r.outcome = { result, by, t: Date.now() };
  r.house = result === 'refund' ? 0 : r.players.length * BET_FEE_C + held - paid;
  roomMsg(r, result === 'refund' ? 'Partida anulada. As apostas foram devolvidas.' : 'Resultado confirmado. Os prêmios foram creditados aos vencedores.');
  persist();
}
function roomOf(user, phases) {
  const r = db.rooms[userRoom.get(user.id)];
  if (!r) fail(404, 'Você não está em uma sala.');
  if (phases && !phases.includes(r.phase)) fail(409, 'Essa ação não está disponível agora.');
  return r;
}
function roomView(r, uid) {
  const me = r.players.find((p) => p.id === uid);
  const myTeam = me ? me.team : 'A';
  return {
    id: r.id, mode: r.mode, type: r.type, stake: r.stake / 100, prize: prizeOf(r.stake) / 100, phase: r.phase, myTeam,
    players: r.players.map((p) => ({ id: p.id, name: nameOf(p.id), epic: p.epic, team: p.team, ready: p.ready, me: p.id === uid })),
    claim: r.claim ? { team: r.claim.team, by: nameOf(r.claim.by), mine: r.claim.team === myTeam } : null,
    msgs: r.msgs.slice(-100).map((m) => ({ t: m.t, sys: m.sys, who: m.who, text: m.text, me: m.uid === uid })),
    proofSent: Object.values(db.disputes).some((d) => d.ref === r.id && d.userId === uid),
    outcome: r.outcome ? { result: r.outcome.result, won: r.outcome.result === 'refund' ? null : r.outcome.result === myTeam } : null,
  };
}
// Roda a cada poucos segundos: tira quem sumiu da fila, forma partidas e resolve prazos vencidos.
function tick() {
  const now = Date.now();
  for (const t of new Set(ticketOf.values())) {
    if (t.users.some((id) => now - (seen.get(id) || 0) > TICKET_STALE_MS)) {
      removeTicket(t);
      t.users.forEach((id) => notify(id, 'Você saiu da fila por inatividade.'));
    }
  }
  for (const key of [...queues.keys()]) tryMatch(key);
  let changed = false;
  for (const r of Object.values(db.rooms)) {
    if (r.phase === 'invite' && now - r.t > INVITE_TIMEOUT_MS) {
      roomMsg(r, 'Tempo esgotado: a partida não foi iniciada.');
      settleRoom(r, 'refund', 'tempo esgotado');
    } else if (r.phase === 'playing' && now - (r.playT || r.t) > PLAY_TIMEOUT_MS) {
      r.phase = 'dispute';
      r.disputeAt = now;
      r.autoDispute = true;
      roomMsg(r, 'Ninguém informou o resultado a tempo. A sala foi enviada à moderação e os valores ficam retidos.');
      changed = true;
    } else if (r.phase === 'awaiting' && now - r.claim.t > CLAIM_TIMEOUT_MS) {
      r.phase = 'dispute';
      r.disputeAt = now;
      r.autoDispute = true;
      roomMsg(r, 'O adversário não respondeu a tempo. A sala foi enviada à moderação e os valores ficam retidos.');
      changed = true;
    } else if (r.phase === 'done' && r.outcome && now - r.outcome.t > 14 * 24 * 3600 * 1000) {
      delete db.rooms[r.id];
      changed = true;
    }
  }
  if (changed) persist();
}

// ----- grupos -----
function partyLocked(p) {
  return p.members.some((id) => ticketOf.has(id) || activeRoom(id));
}
function partyBase(userId) {
  const p = parties.get(partyOf.get(userId));
  const invites = [];
  for (const q of parties.values()) {
    const iv = q.invites[userId];
    if (iv && Date.now() - iv.t < 10 * 60 * 1000) invites.push({ partyId: q.id, from: nameOf(q.leader) });
  }
  if (!p) return { party: null, invites };
  return {
    invites,
    party: {
      id: p.id, code: p.code, leader: p.leader, play: p.play,
      members: p.members.map((id) => ({ id, name: nameOf(id), team: p.teams[id] || 'A', epic: epicOf(id) })),
      invites: Object.keys(p.invites).map((id) => ({ id, name: nameOf(id) })),
    },
  };
}
// Tudo que a tela precisa de uma vez: grupo, fila, sala, saldo e avisos.
function partyView(userId) {
  const t = ticketOf.get(userId);
  const r = db.rooms[userRoom.get(userId)];
  const waiting = { 1: 0, 2: 0, 3: 0, 4: 0 };
  for (const q of queues.values()) for (const tk of q) waiting[tk.mode] += tk.size;
  const notes = notices.get(userId) || [];
  notices.delete(userId);
  return {
    ...partyBase(userId),
    queue: t ? { mode: t.mode, type: t.type, stake: t.stake / 100, size: t.size, party: Boolean(t.partyId), elapsed: Date.now() - t.t, waiting: (queues.get(t.key) || []).reduce((a, x) => a + x.size, 0) } : null,
    room: r ? roomView(r, userId) : null,
    waiting,
    notices: notes,
    balance: db.users[userId] ? db.users[userId].balance / 100 : 0,
  };
}
function leaveParty(userId) {
  const t = ticketOf.get(userId);
  if (t) {
    removeTicket(t);
    t.users.filter((id) => id !== userId).forEach((id) => notify(id, 'O grupo saiu da fila porque um jogador saiu.'));
  }
  const p = parties.get(partyOf.get(userId));
  partyOf.delete(userId);
  if (!p) return;
  p.members = p.members.filter((id) => id !== userId);
  delete p.teams[userId];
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
  if (ticketOf.has(userId) || activeRoom(userId)) fail(409, 'Termine a fila ou a partida atual antes de entrar em um grupo.');
  if (partyLocked(p)) fail(409, 'O grupo está na fila ou em uma partida.');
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
  if (!p || partyLocked(p)) return;
  for (const id of p.members.slice()) if (id !== userId && Date.now() - (seen.get(id) || 0) > 120000) leaveParty(id);
}


// Ao ligar o servidor: refaz os vínculos jogador→sala e devolve apostas retidas que ficaram sem sala (falha antiga).
function recover() {
  for (const r of Object.values(db.rooms)) if (r.phase !== 'done') r.players.forEach((p) => userRoom.set(p.id, r.id));
  let n = 0;
  for (const u of Object.values(db.users)) {
    for (const ref of Object.keys(u.holds || {})) {
      const r = db.rooms[ref];
      if (r && r.phase !== 'done') continue;
      const h = u.holds[ref];
      delete u.holds[ref];
      u.balance += h.stake + BET_FEE_C;
      addTx(u, 'Estorno · aposta sem partida', h.stake + BET_FEE_C, 'Concluído', ref + ':o');
      n++;
    }
  }
  if (n) {
    console.log(`Recuperação: ${n} aposta(s) retida(s) sem sala foram devolvidas.`);
    persist();
  }
}
recover();
setInterval(() => {
  try {
    tick();
  } catch (e) {
    console.error('tick falhou:', e.stack || e.message);
  }
}, TICK_MS);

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
function adminRooms() {
  const side = (r, t) => r.players.filter((p) => p.team === t).map((p) => ({ ...userLabel(p.id), epic: p.epic }));
  return Object.values(db.rooms)
    .filter((r) => r.phase === 'dispute')
    .sort((a, b) => (a.disputeAt || a.t) - (b.disputeAt || b.t))
    .map((r) => ({
      id: r.id, mode: r.mode, type: r.type, stake: r.stake / 100, prize: prizeOf(r.stake) / 100, t: r.t, disputeAt: r.disputeAt || null,
      auto: Boolean(r.autoDispute), claim: r.claim ? { team: r.claim.team, by: nameOf(r.claim.by) } : null,
      teams: { A: side(r, 'A'), B: side(r, 'B') },
      msgs: r.msgs.slice(-40).map((m) => ({ t: m.t, who: m.who, text: m.text })),
      disputes: Object.values(db.disputes).filter((d) => d.ref === r.id).sort((a, b) => a.t - b.t).map(adminDispute),
    }));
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
        roomsDispute: Object.values(db.rooms).filter((r) => r.phase === 'dispute').length,
        roomsActive: Object.values(db.rooms).filter((r) => r.phase !== 'done').length,
        inQueue: ticketOf.size,
        revenue: Object.values(db.rooms).reduce((a, r) => a + (r.house || 0), 0) / 100,
      },
      disputes: adminDisputes(),
      rooms: adminRooms(),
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
  'POST /api/admin/room/resolve': ({ user, body }) => {
    adminOnly(user);
    const r = db.rooms[String(body.id)];
    if (!r) fail(404, 'Sala não encontrada.');
    if (r.phase === 'done') fail(409, 'Essa sala já foi encerrada.');
    const result = String(body.result);
    if (!['A', 'B', 'refund'].includes(result)) fail(400, 'Resultado inválido.');
    const note = String(body.note || '').trim().slice(0, 300);
    roomMsg(r, `Moderação: ${result === 'refund' ? 'partida anulada e apostas devolvidas' : `vitória do time ${result}`}.${note ? ' ' + note : ''}`);
    settleRoom(r, result, 'admin ' + user.id);
    for (const d of Object.values(db.disputes)) {
      if (d.ref === r.id && d.status === 'aberta') {
        d.status = 'analisada';
        d.doneAt = Date.now();
        d.by = user.id;
        if (note) d.note = note;
      }
    }
    persist();
    console.log(`SALA ${r.id} resolvida por admin ${user.id}: ${result}`);
    return { ok: true };
  },
  'POST /api/dispute/create': ({ user, body }) => {
    const r = db.rooms[String(body.ref || '')];
    const me = r && r.players.find((p) => p.id === user.id);
    if (!me) fail(404, 'Partida não encontrada.');
    if (!['awaiting', 'dispute'].includes(r.phase)) fail(409, 'Esta partida não pode ser contestada agora.');
    if (r.phase === 'awaiting' && r.claim.team === me.team) fail(409, 'Aguarde o adversário responder.');
    const desc = String(body.desc || '').trim().slice(0, 800);
    if (desc.length < 10) fail(400, 'Descreva o que aconteceu em pelo menos 10 caracteres.');
    if (Object.values(db.disputes).some((x) => x.userId === user.id && x.ref === r.id)) fail(409, 'Você já enviou a contestação desta partida.');
    const str = (v, n) => String(v == null ? '' : v).slice(0, n);
    const d = {
      id: crypto.randomUUID(), userId: user.id, ref: r.id, reason: str(body.reason, 120), desc, files: [], status: 'aberta', t: Date.now(),
      match: {
        mode: r.mode, type: r.type, stake: r.stake / 100, claimedBy: r.claim ? str(label(r.players.find((p) => p.id === r.claim.by)), 40) : '',
        opponents: r.players.filter((p) => p.team !== me.team).slice(0, 4).map((p) => str(label(p), 40)),
      },
    };
    db.disputes[d.id] = d;
    if (r.phase === 'awaiting') {
      r.phase = 'dispute';
      r.disputeAt = Date.now();
      roomMsg(r, `${nameOf(user.id)} contestou o resultado. A moderação vai analisar as provas e decidir.`);
    }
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

  // ----- fila e salas (jogadores reais) -----
  'POST /api/queue/join': ({ user, body }) => {
    const mode = Number(body.mode);
    const stake = cents(body.stake);
    if (![1, 2, 3, 4].includes(mode) || !TYPE_NAMES.includes(body.type)) fail(400, 'Configuração inválida.');
    if (!(stake >= 100 && stake <= 100000)) fail(400, 'Aposta inválida (R$ 1,00 a R$ 1.000,00).');
    noteEpic(user.id, body.epic);
    const p = parties.get(partyOf.get(user.id));
    if (p && p.leader !== user.id) fail(403, 'Só o líder do grupo pode entrar na fila.');
    const ids = p ? p.members.slice() : [user.id];
    for (const id of ids) {
      if (ticketOf.has(id)) fail(409, id === user.id ? 'Você já está na fila.' : `${nameOf(id)} já está na fila.`);
      if (activeRoom(id)) fail(409, id === user.id ? 'Você já está em uma partida. Termine-a primeiro.' : `${nameOf(id)} ainda está em uma partida.`);
      if (cancelBlocked(id)) fail(429, id === user.id ? 'Você cancelou partidas demais. Aguarde alguns minutos.' : `${nameOf(id)} cancelou partidas demais e precisa aguardar.`);
      if (!epicOf(id)) fail(400, id === user.id ? 'Informe seu ID da Epic.' : `${nameOf(id)} ainda não informou o ID da Epic.`);
      const u = db.users[id];
      if (!u || u.balance < stake + BET_FEE_C) {
        fail(402, id === user.id ? `Saldo insuficiente: a aposta de ${money(stake)} mais a taxa de ${money(BET_FEE_C)} precisam estar no saldo. Faça um depósito.` : `${nameOf(id)} não tem saldo suficiente para esta aposta.`);
      }
    }
    if (p && p.play === 'split') {
      const A = ids.filter((id) => p.teams[id] !== 'B');
      const B = ids.filter((id) => p.teams[id] === 'B');
      if (A.length !== mode || B.length !== mode) fail(409, `Para dividir o grupo, cada time precisa ter ${mode} jogador(es) do próprio grupo (${mode}v${mode}). Hoje: ${A.length} x ${B.length}.`);
      const res = createRoom(A, B, mode, body.type, stake);
      if (res.lack) fail(402, 'Alguém do grupo ficou sem saldo. Tente novamente.');
      return partyView(user.id);
    }
    if (ids.length > mode) fail(409, `O grupo tem ${ids.length} jogadores: escolha ${ids.length}v${ids.length} ou maior.`);
    const t = { key: `${mode}|${body.type}|${stake}`, mode, type: body.type, stake, users: ids, size: ids.length, partyId: p ? p.id : null, t: Date.now() };
    if (!queues.has(t.key)) queues.set(t.key, []);
    queues.get(t.key).push(t);
    ids.forEach((id) => {
      ticketOf.set(id, t);
      seen.set(id, Date.now());
    });
    tryMatch(t.key);
    return partyView(user.id);
  },
  'POST /api/queue/cancel': ({ user }) => {
    const t = ticketOf.get(user.id);
    if (t) {
      removeTicket(t);
      t.users.filter((id) => id !== user.id).forEach((id) => notify(id, `${nameOf(user.id)} saiu da fila.`));
    }
    return partyView(user.id);
  },
  'POST /api/room/chat': ({ user, body }) => {
    const r = roomOf(user);
    if (r.phase === 'done') fail(409, 'A sala foi encerrada.');
    const text = String(body.text || '').trim().slice(0, 300);
    if (!text) fail(400, 'Mensagem vazia.');
    if (Date.now() - (lastChat.get(user.id) || 0) < 600) fail(429, 'Devagar!');
    lastChat.set(user.id, Date.now());
    roomMsg(r, text, nameOf(user.id), user.id);
    return { ok: true };
  },
  'POST /api/room/ready': ({ user, body }) => {
    const r = roomOf(user, ['invite']);
    noteEpic(user.id, body.epic);
    const me = r.players.find((p) => p.id === user.id);
    me.ready = true;
    me.epic = epicOf(user.id);
    roomMsg(r, `${nameOf(user.id)} está no jogo.`);
    if (r.players.every((p) => p.ready)) {
      r.phase = 'playing';
      r.playT = Date.now();
      roomMsg(r, 'Todos estão no jogo. Boa partida! Quando terminar, o vencedor informa o resultado aqui.');
    }
    persist();
    return partyView(user.id);
  },
  'POST /api/room/result': ({ user, body }) => {
    const r = roomOf(user, ['playing', 'awaiting']);
    const me = r.players.find((p) => p.id === user.id);
    const other = me.team === 'A' ? 'B' : 'A';
    if (body.won === false) {
      roomMsg(r, `${nameOf(user.id)} reconheceu a derrota.`);
      settleRoom(r, other, `derrota reconhecida por ${nameOf(user.id)}`);
    } else if (body.won === true) {
      if (r.phase === 'awaiting') fail(409, r.claim.team === me.team ? 'Você já declarou a vitória. Aguarde o adversário.' : 'O adversário já declarou vitória: aceite ou conteste.');
      r.phase = 'awaiting';
      r.claim = { team: me.team, by: user.id, t: Date.now() };
      roomMsg(r, `${nameOf(user.id)} declarou a vitória do time ${me.team}. O adversário precisa confirmar ou contestar.`);
      persist();
    } else fail(400, 'Resultado inválido.');
    return partyView(user.id);
  },
  'POST /api/room/accept': ({ user }) => {
    const r = roomOf(user, ['awaiting']);
    const me = r.players.find((p) => p.id === user.id);
    if (me.team === r.claim.team) fail(409, 'Só o adversário pode confirmar.');
    roomMsg(r, `${nameOf(user.id)} confirmou o resultado.`);
    settleRoom(r, r.claim.team, `confirmado por ${nameOf(user.id)}`);
    return partyView(user.id);
  },
  'POST /api/room/cancel': ({ user }) => {
    const r = roomOf(user, ['invite']);
    const u = db.users[user.id];
    u.cancels = (u.cancels || []).filter((t) => Date.now() - t < 3600 * 1000).concat(Date.now());
    roomMsg(r, `${nameOf(user.id)} cancelou a partida antes de começar.`);
    settleRoom(r, 'refund', `cancelada por ${nameOf(user.id)}`);
    return partyView(user.id);
  },
  'POST /api/room/leave': ({ user }) => {
    const r = db.rooms[userRoom.get(user.id)];
    if (r && r.phase !== 'done') fail(409, 'A partida ainda não terminou.');
    userRoom.delete(user.id);
    return partyView(user.id);
  },

  // ----- grupos -----
  'GET /api/party': ({ user }) => {
    seen.set(user.id, Date.now());
    prune(user.id);
    return partyView(user.id);
  },
  'POST /api/party/create': ({ user, body }) => {
    if (partyOf.has(user.id)) fail(409, 'Você já está em um grupo.');
    if (ticketOf.has(user.id) || activeRoom(user.id)) fail(409, 'Termine a fila ou a partida atual antes de criar um grupo.');
    noteEpic(user.id, body.epic);
    const p = { id: crypto.randomUUID(), code: newCode(), leader: user.id, members: [user.id], invites: {}, play: 'together', teams: { [user.id]: 'A' } };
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
    if (partyLocked(p)) fail(409, 'O grupo está na fila ou em uma partida.');
    leaveParty(id);
    return partyView(user.id);
  },
  'POST /api/party/epic': ({ user, body }) => {
    noteEpic(user.id, body.epic);
    return partyView(user.id);
  },
  'POST /api/party/play': ({ user, body }) => {
    const p = leaderParty(user.id);
    if (partyLocked(p)) fail(409, 'O grupo está na fila ou em uma partida.');
    if (!['together', 'split'].includes(body.play)) fail(400, 'Modo inválido.');
    p.play = body.play;
    return partyView(user.id);
  },
  'POST /api/party/team': ({ user, body }) => {
    const p = leaderParty(user.id);
    if (partyLocked(p)) fail(409, 'O grupo está na fila ou em uma partida.');
    const id = String(body.userId);
    if (!p.members.includes(id)) fail(400, 'Jogador inválido.');
    p.teams[id] = p.teams[id] === 'B' ? 'A' : 'B';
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
  seen.set(user.id, Date.now());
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
      return user ? json(res, 200, { user: { ...user, admin: ADMINS.has(String(user.id)) }, adminConfigured: ADMINS.size > 0, demo: DEMO }) : json(res, 401, { error: 'não autenticado' });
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
