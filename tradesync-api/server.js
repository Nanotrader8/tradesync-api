// ═══════════════════════════════════════════════════════
// TradeSync Pro — API Server
// Deploy no Railway: railway.app
// ═══════════════════════════════════════════════════════

const http    = require('http');
const crypto  = require('crypto');

// ── Configuração ──────────────────────────────────────
const PORT         = process.env.PORT || 4000;
const SUPABASE_URL = process.env.SUPABASE_URL || 'https://xbrrgzutjrxqhwetxpte.supabase.co';
const SUPABASE_KEY = process.env.SUPABASE_KEY || 'sb_publishable_HYjh4dlI8FkMN3k6XZiscg_0RIJsSWR';

// ── Supabase REST helper ───────────────────────────────
async function sb(method, table, body = null, query = '', token = null) {
  const url = `${SUPABASE_URL}/rest/v1/${table}${query}`;
  const headers = {
    'Content-Type':  'application/json',
    'apikey':        SUPABASE_KEY,
    'Authorization': `Bearer ${token || SUPABASE_KEY}`,
    'Prefer':        method === 'POST' ? 'return=representation' : 'return=representation'
  };
  const opts = { method, headers };
  if (body) opts.body = JSON.stringify(body);

  const res = await fetch(url, opts);
  const text = await res.text();
  try { return { ok: res.ok, status: res.status, data: JSON.parse(text) }; }
  catch { return { ok: res.ok, status: res.status, data: text }; }
}

// ── Crypto helpers ─────────────────────────────────────
function hashPassword(pass) {
  return crypto.createHash('sha256').update(pass + 'tradesync_salt_2025').digest('hex');
}

function generateToken() {
  return crypto.randomBytes(48).toString('hex');
}

// ── Session validation ─────────────────────────────────
async function validateSession(req) {
  const auth = req.headers['authorization'];
  if (!auth || !auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7);
  const res = await sb('GET', 'sessions', null,
    `?token=eq.${token}&expires_at=gt.${new Date().toISOString()}&select=*,users(*)&limit=1`
  );
  if (!res.ok || !res.data?.length) return null;
  return res.data[0];
}

// ── HTTP helpers ───────────────────────────────────────
function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(new Error('Invalid JSON')); }
    });
  });
}

function json(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type':                'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS',
    'Access-Control-Allow-Headers':'Content-Type,Authorization'
  });
  res.end(body);
}

// ══════════════════════════════════════════════════════
// ROTAS
// ══════════════════════════════════════════════════════

// ── POST /auth/register ────────────────────────────────
async function register(req, res, body) {
  const { name, email, password } = body;
  if (!name || !email || !password)
    return json(res, 400, { error: 'name, email e password são obrigatórios' });

  // Check if email exists
  const existing = await sb('GET', 'users', null, `?email=eq.${email}&limit=1`);
  if (existing.data?.length > 0)
    return json(res, 409, { error: 'Email já registado' });

  // Create user
  const result = await sb('POST', 'users', {
    name, email: email.toLowerCase(),
    password_hash: hashPassword(password),
    plan: 'Free Trader'
  });
  if (!result.ok) return json(res, 500, { error: 'Erro ao criar conta' });

  const user = result.data[0];

  // Create default config
  await sb('POST', 'user_config', { user_id: user.id });

  // Create session
  const token    = generateToken();
  const expiresAt = new Date(Date.now() + 30 * 24 * 3600000); // 30 dias
  await sb('POST', 'sessions', { user_id: user.id, token, expires_at: expiresAt.toISOString() });

  json(res, 201, {
    token,
    user: { id: user.id, name: user.name, email: user.email, plan: user.plan }
  });
}

// ── POST /auth/login ───────────────────────────────────
async function login(req, res, body) {
  const { email, password } = body;
  if (!email || !password)
    return json(res, 400, { error: 'Email e password são obrigatórios' });

  const result = await sb('GET', 'users', null,
    `?email=eq.${email.toLowerCase()}&limit=1`
  );
  if (!result.ok || !result.data?.length)
    return json(res, 401, { error: 'Email não encontrado' });

  const user = result.data[0];
  if (user.password_hash !== hashPassword(password))
    return json(res, 401, { error: 'Password incorrecta' });

  // Create session
  const token     = generateToken();
  const expiresAt = new Date(Date.now() + 30 * 24 * 3600000);
  await sb('POST', 'sessions', { user_id: user.id, token, expires_at: expiresAt.toISOString() });

  json(res, 200, {
    token,
    user: { id: user.id, name: user.name, email: user.email, plan: user.plan }
  });
}

// ── POST /auth/logout ──────────────────────────────────
async function logout(req, res) {
  const auth = req.headers['authorization'];
  if (auth?.startsWith('Bearer ')) {
    const token = auth.slice(7);
    await sb('DELETE', 'sessions', null, `?token=eq.${token}`);
  }
  json(res, 200, { success: true });
}

// ── GET /me ────────────────────────────────────────────
async function getMe(req, res) {
  const sess = await validateSession(req);
  if (!sess) return json(res, 401, { error: 'Sessão inválida' });
  const user = sess.users;
  json(res, 200, { id: user.id, name: user.name, email: user.email, plan: user.plan });
}

// ── ACCOUNTS ───────────────────────────────────────────
async function getAccounts(req, res, sess) {
  const result = await sb('GET', 'accounts', null,
    `?user_id=eq.${sess.user_id}&order=created_at.asc`
  );
  json(res, 200, result.data || []);
}

async function createAccount(req, res, body, sess) {
  const result = await sb('POST', 'accounts', { ...body, user_id: sess.user_id });
  if (!result.ok) return json(res, 500, { error: 'Erro ao criar conta' });
  json(res, 201, result.data[0]);
}

async function deleteAccount(req, res, id, sess) {
  await sb('DELETE', 'accounts', null, `?id=eq.${id}&user_id=eq.${sess.user_id}`);
  json(res, 200, { success: true });
}

async function updateAccount(req, res, body, id, sess) {
  const result = await sb('PATCH', 'accounts', body,
    `?id=eq.${id}&user_id=eq.${sess.user_id}`
  );
  json(res, 200, result.data?.[0] || {});
}

// ── TRADES ─────────────────────────────────────────────
async function getTrades(req, res, sess) {
  const result = await sb('GET', 'trades', null,
    `?user_id=eq.${sess.user_id}&order=open_at.desc&limit=1000`
  );
  json(res, 200, result.data || []);
}

async function createTrade(req, res, body, sess) {
  const result = await sb('POST', 'trades', { ...body, user_id: sess.user_id });
  if (!result.ok) return json(res, 500, { error: 'Erro ao criar trade' });
  json(res, 201, result.data[0]);
}

async function updateTrade(req, res, body, id, sess) {
  const result = await sb('PATCH', 'trades', body,
    `?id=eq.${id}&user_id=eq.${sess.user_id}`
  );
  json(res, 200, result.data?.[0] || {});
}

async function deleteTrade(req, res, id, sess) {
  await sb('DELETE', 'trades', null, `?id=eq.${id}&user_id=eq.${sess.user_id}`);
  json(res, 200, { success: true });
}

// ── FUTURES TRADES ─────────────────────────────────────
async function getFutTrades(req, res, sess) {
  const result = await sb('GET', 'fut_trades', null,
    `?user_id=eq.${sess.user_id}&order=open_at.desc&limit=1000`
  );
  json(res, 200, result.data || []);
}

async function createFutTrade(req, res, body, sess) {
  const result = await sb('POST', 'fut_trades', { ...body, user_id: sess.user_id });
  if (!result.ok) return json(res, 500, { error: 'Erro ao criar trade' });
  json(res, 201, result.data[0]);
}

async function updateFutTrade(req, res, body, id, sess) {
  const result = await sb('PATCH', 'fut_trades', body,
    `?id=eq.${id}&user_id=eq.${sess.user_id}`
  );
  json(res, 200, result.data?.[0] || {});
}

// ── PROP ACCOUNTS ──────────────────────────────────────
async function getPropAccounts(req, res, sess) {
  const result = await sb('GET', 'prop_accounts', null,
    `?user_id=eq.${sess.user_id}&order=created_at.asc`
  );
  json(res, 200, result.data || []);
}

async function createPropAccount(req, res, body, sess) {
  const result = await sb('POST', 'prop_accounts', { ...body, user_id: sess.user_id });
  if (!result.ok) return json(res, 500, { error: 'Erro ao criar prop account' });
  json(res, 201, result.data[0]);
}

async function updatePropAccount(req, res, body, id, sess) {
  const result = await sb('PATCH', 'prop_accounts', body,
    `?id=eq.${id}&user_id=eq.${sess.user_id}`
  );
  json(res, 200, result.data?.[0] || {});
}

async function deletePropAccount(req, res, id, sess) {
  await sb('DELETE', 'prop_accounts', null, `?id=eq.${id}&user_id=eq.${sess.user_id}`);
  json(res, 200, { success: true });
}

// ── CONFIG ─────────────────────────────────────────────
async function getConfig(req, res, sess) {
  const result = await sb('GET', 'user_config', null,
    `?user_id=eq.${sess.user_id}&limit=1`
  );
  json(res, 200, result.data?.[0] || {});
}

async function updateConfig(req, res, body, sess) {
  // Upsert config
  const existing = await sb('GET', 'user_config', null,
    `?user_id=eq.${sess.user_id}&limit=1`
  );
  if (existing.data?.length) {
    await sb('PATCH', 'user_config', { ...body, updated_at: new Date().toISOString() },
      `?user_id=eq.${sess.user_id}`
    );
  } else {
    await sb('POST', 'user_config', { ...body, user_id: sess.user_id });
  }
  json(res, 200, { success: true });
}

// ── BULK SYNC ──────────────────────────────────────────
// Sincroniza todos os dados de uma vez (usado na migração do localStorage)
async function bulkSync(req, res, body, sess) {
  const { accounts, trades, futTrades, propAccounts, config } = body;
  const userId = sess.user_id;

  try {
    // Sync accounts
    if (accounts?.length) {
      await sb('DELETE', 'accounts', null, `?user_id=eq.${userId}`);
      for (const acc of accounts) {
        await sb('POST', 'accounts', {
          user_id: userId, name: acc.name, broker: acc.broker,
          platform: acc.platform, number: acc.number,
          balance: acc.balance || 0, pnl: acc.pnl || 0,
          type: acc.type || 'master', market: acc.market || 'cfd',
          active: acc.active !== false
        });
      }
    }

    // Sync trades
    if (trades?.length) {
      await sb('DELETE', 'trades', null, `?user_id=eq.${userId}`);
      for (const t of trades) {
        await sb('POST', 'trades', {
          user_id: userId, sym: t.sym, type: t.type,
          entry: t.entry, exit_price: t.exit,
          lots: t.lots, pnl: t.pnl || 0,
          r_multiple: t.rMultiple || 0,
          setup: t.setup || [], emotion: t.emotion || '',
          notes: t.notes || '', market: t.market || 'cfd',
          open_at: t.open ? new Date(t.open).toISOString() : new Date().toISOString(),
          close_at: t.close ? new Date(t.close).toISOString() : null
        });
      }
    }

    // Sync fut trades
    if (futTrades?.length) {
      await sb('DELETE', 'fut_trades', null, `?user_id=eq.${userId}`);
      for (const t of futTrades) {
        await sb('POST', 'fut_trades', {
          user_id: userId, sym: t.sym, dir: t.dir,
          contracts: t.contracts || 1,
          entry: t.entry, exit_price: t.exit,
          pnl: t.pnl || 0, is_open: t.isOpen || false,
          market: 'fut',
          open_at: t.open ? new Date(t.open).toISOString() : new Date().toISOString(),
          close_at: t.close ? new Date(t.close).toISOString() : null
        });
      }
    }

    // Sync prop accounts
    if (propAccounts?.length) {
      await sb('DELETE', 'prop_accounts', null, `?user_id=eq.${userId}`);
      for (const p of propAccounts) {
        await sb('POST', 'prop_accounts', {
          user_id: userId, firm: p.firm, name: p.name,
          type: p.type, size: p.size, balance: p.balance,
          target: p.target, daily_loss: p.dailyLoss,
          max_dd: p.maxDD, current_dd: p.currentDD,
          min_days: p.minDays, days_done: p.daysDone,
          pnl: p.pnl, status: p.status
        });
      }
    }

    // Sync config
    if (config) await updateConfig(req, res, config, sess);

    json(res, 200, { success: true, message: 'Dados sincronizados com sucesso!' });
  } catch (e) {
    json(res, 500, { error: 'Erro na sincronização: ' + e.message });
  }
}

// ══════════════════════════════════════════════════════
// ROUTER
// ══════════════════════════════════════════════════════
const server = http.createServer(async (req, res) => {
  const url    = req.url.split('?')[0];
  const method = req.method;

  // CORS preflight
  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin':  '*',
      'Access-Control-Allow-Methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,Authorization'
    });
    return res.end();
  }

  let body = {};
  if (['POST','PUT','PATCH'].includes(method)) {
    try { body = await parseBody(req); }
    catch { return json(res, 400, { error: 'JSON inválido' }); }
  }

  try {
    // ── Public routes ──
    if (url === '/' || url === '/health')
      return json(res, 200, { status: 'online', version: '1.0.0', timestamp: new Date().toISOString() });

    if (url === '/auth/register' && method === 'POST') return await register(req, res, body);
    if (url === '/auth/login'    && method === 'POST') return await login(req, res, body);
    if (url === '/auth/logout'   && method === 'POST') return await logout(req, res);

    // ── Protected routes — require session ──
    const sess = await validateSession(req);
    if (!sess) return json(res, 401, { error: 'Autenticação necessária' });

    // Me
    if (url === '/me' && method === 'GET') return await getMe(req, res);

    // Accounts
    if (url === '/accounts' && method === 'GET')    return await getAccounts(req, res, sess);
    if (url === '/accounts' && method === 'POST')   return await createAccount(req, res, body, sess);

    const accMatch = url.match(/^\/accounts\/([^/]+)$/);
    if (accMatch) {
      const id = accMatch[1];
      if (method === 'PATCH')  return await updateAccount(req, res, body, id, sess);
      if (method === 'DELETE') return await deleteAccount(req, res, id, sess);
    }

    // Trades
    if (url === '/trades' && method === 'GET')  return await getTrades(req, res, sess);
    if (url === '/trades' && method === 'POST') return await createTrade(req, res, body, sess);

    const tradeMatch = url.match(/^\/trades\/([^/]+)$/);
    if (tradeMatch) {
      const id = tradeMatch[1];
      if (method === 'PATCH')  return await updateTrade(req, res, body, id, sess);
      if (method === 'DELETE') return await deleteTrade(req, res, id, sess);
    }

    // Futures trades
    if (url === '/fut-trades' && method === 'GET')  return await getFutTrades(req, res, sess);
    if (url === '/fut-trades' && method === 'POST') return await createFutTrade(req, res, body, sess);

    const futMatch = url.match(/^\/fut-trades\/([^/]+)$/);
    if (futMatch) {
      if (method === 'PATCH') return await updateFutTrade(req, res, body, futMatch[1], sess);
    }

    // Prop accounts
    if (url === '/props' && method === 'GET')  return await getPropAccounts(req, res, sess);
    if (url === '/props' && method === 'POST') return await createPropAccount(req, res, body, sess);

    const propMatch = url.match(/^\/props\/([^/]+)$/);
    if (propMatch) {
      const id = propMatch[1];
      if (method === 'PATCH')  return await updatePropAccount(req, res, body, id, sess);
      if (method === 'DELETE') return await deletePropAccount(req, res, id, sess);
    }

    // Config
    if (url === '/config' && method === 'GET')   return await getConfig(req, res, sess);
    if (url === '/config' && method === 'PATCH') return await updateConfig(req, res, body, sess);

    // Bulk sync (migração do localStorage)
    if (url === '/sync' && method === 'POST') return await bulkSync(req, res, body, sess);

    json(res, 404, { error: 'Rota não encontrada' });
  } catch (e) {
    console.error('Server error:', e);
    json(res, 500, { error: 'Erro interno: ' + e.message });
  }
});

server.listen(PORT, () => {
  console.log(`✅ TradeSync API online na porta ${PORT}`);
  console.log(`   Supabase: ${SUPABASE_URL}`);
});
