'use strict';
// Servidor do TOKENS.GG: serve o site e faz o login com Discord (OAuth2, authorization code).
// Sem dependências: usa só módulos nativos do Node 18+.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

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

// ---------- servidor ----------
const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname === '/auth/discord' && req.method === 'GET') return startAuth(req, res);
    if (url.pathname === '/auth/discord/callback' && req.method === 'GET') return await finishAuth(req, res, url);
    if (url.pathname === '/auth/logout' && req.method === 'POST') {
      setCookie(res, 'tk_session', '', 0);
      res.writeHead(204);
      return res.end();
    }
    if (url.pathname === '/api/me' && req.method === 'GET') {
      const user = currentUser(req);
      return user ? json(res, 200, { user }) : json(res, 401, { error: 'não autenticado' });
    }
    if (req.method === 'GET' || req.method === 'HEAD') return serveStatic(req, res, url.pathname);
    res.writeHead(405);
    res.end('Método não permitido');
  } catch (e) {
    console.error('erro:', e.message);
    if (url.pathname.startsWith('/auth/')) return redirect(res, '/?login=erro');
    json(res, 500, { error: 'erro interno' });
  }
});

server.listen(PORT, () => console.log(`TOKENS.GG em http://localhost:${PORT}`));
