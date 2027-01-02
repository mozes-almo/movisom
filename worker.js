/* Movisom Angola · Cloudflare Worker
   - serve o site (public/) e injecta o catálogo (produtos, descontos, banners) na página
   - recebe encomendas dos clientes e gere as contas dos clientes (email + palavra-passe)
   - API protegida por palavra-passe para o painel /admin
   - stock por produto, avaliações dos clientes (visíveis a todos) e avisos de novas encomendas */

import { SCHEMA, SEED } from "./sql.js";

const TOKEN_HOURS = 12;
const ICONS = /^[a-z]{2,20}$/;
// o painel antigo escrevia «Jogos Consolas e Desporto» (sem vírgula); a loja usa «Jogos, Consolas e Desporto»
const fixCat = c => String(c == null ? "" : c).trim() === "Jogos Consolas e Desporto" ? "Jogos, Consolas e Desporto" : c;
const LOW_STOCK = 3; // "stock baixo" a partir deste número de unidades (igual ao painel)
const STATUSES = ["pendente", "pago", "entregue", "cancelado"];
const enc = new TextEncoder();

/* ---------- helpers ---------- */
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extra } });
const fail = (status, message) => json({ error: message }, status);
class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
const bad = message => new HttpError(400, message);

const int = (v, min, max, label) => {
  const n = typeof v === "string" && v.trim() !== "" ? Number(v) : v;
  if (!Number.isInteger(n) || n < min || n > max) throw bad(`${label} inválido`);
  return n;
};
const str = (v, max, label, required = false) => {
  const s = v == null ? "" : String(v).trim();
  if (required && !s) throw bad(`${label} é obrigatório`);
  if (s.length > max) throw bad(`${label} é demasiado longo`);
  if (/[<>]/.test(s)) throw bad(`${label}: os caracteres < e > não são permitidos`);
  return s;
};
const colour = (v, fallback) => (/^#[0-9a-fA-F]{6}$/.test(v || "") ? v : fallback);
const imgRef = v => {
  if (v == null || v === "") return null;
  if (/^(k:[a-z0-9_-]{1,30}|i:[a-f0-9]{12,32})$/.test(v)) return v;
  throw bad("Imagem inválida");
};
const MAX_PHOTOS = 8; // principal + 7 extra
const photoList = v => { try { const a = JSON.parse(v || "[]"); return Array.isArray(a) ? a.filter(x => typeof x === "string") : []; } catch { return []; } };
const hex = bytes => [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
const randomId = (n = 12) => hex(crypto.getRandomValues(new Uint8Array(n / 2)));
const b64url = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function readJson(request) {
  const len = Number(request.headers.get("content-length") || 0);
  if (len > 1_500_000) throw new HttpError(413, "Pedido demasiado grande");
  try { return await request.json(); } catch { throw bad("JSON inválido"); }
}

/* ---------- autenticação ---------- */
async function hmac(secret, message) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}
const secretOf = env => (env.SESSION_SECRET || env.ADMIN_PASSWORD || "");
async function safeEqual(a, b) {
  const [x, y] = await Promise.all([crypto.subtle.digest("SHA-256", enc.encode(a)), crypto.subtle.digest("SHA-256", enc.encode(b))]);
  const ax = new Uint8Array(x), ay = new Uint8Array(y);
  let diff = 0; for (let i = 0; i < ax.length; i++) diff |= ax[i] ^ ay[i];
  return diff === 0;
}
async function makeToken(env) {
  const exp = Date.now() + TOKEN_HOURS * 3600_000;
  return `${exp}.${b64url(await hmac(secretOf(env), "admin." + exp))}`;
}
async function isAuthed(request, env) {
  if (!env.ADMIN_PASSWORD) return false;
  const m = /^Bearer (\d+)\.([\w-]+)$/.exec(request.headers.get("authorization") || "");
  if (!m || Number(m[1]) < Date.now()) return false;
  return safeEqual(m[2], b64url(await hmac(secretOf(env), "admin." + m[1])));
}
async function login(request, env) {
  if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD) throw new HttpError(503, "Configure os secrets ADMIN_EMAIL e ADMIN_PASSWORD no Cloudflare.");
  const ip = request.headers.get("cf-connecting-ip") || "local";
  const since = Date.now() - 15 * 60_000;
  let limited = true; // sem tabela "attempts" (antes da preparação) não há limite
  try {
    await env.DB.prepare("DELETE FROM attempts WHERE ts < ?").bind(since).run();
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM attempts WHERE ip = ?").bind(ip).first();
    if (n.n >= 8) throw new HttpError(429, "Demasiadas tentativas. Tente de novo dentro de 15 minutos.");
  } catch (e) { if (e instanceof HttpError) throw e; limited = false; }
  const body = await readJson(request);
  const email = String(body.email || "").trim().toLowerCase();
  const expectedEmail = String(env.ADMIN_EMAIL).trim().toLowerCase();
  const [emailOk, passwordOk] = await Promise.all([
    safeEqual(email, expectedEmail),
    safeEqual(String(body.password || ""), env.ADMIN_PASSWORD)
  ]);
  if (!emailOk || !passwordOk) {
    if (limited) await env.DB.prepare("INSERT INTO attempts (ip, ts) VALUES (?, ?)").bind(ip, Date.now()).run();
    throw new HttpError(401, "Email ou palavra-passe errados");
  }
  if (limited) await env.DB.prepare("DELETE FROM attempts WHERE ip = ?").bind(ip).run();
  return json({ token: await makeToken(env), hours: TOKEN_HOURS });
}

/* ---------- actualização automática da base de dados (lojas já criadas) ---------- */
const REVIEWS_SQL = "CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, product_id INTEGER NOT NULL, customer_id INTEGER NOT NULL, name TEXT NOT NULL DEFAULT '', stars INTEGER NOT NULL, text TEXT NOT NULL DEFAULT '', rec INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 0, hidden INTEGER NOT NULL DEFAULT 0, reply TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE (product_id, customer_id))";
const CARTS_SQL = "CREATE TABLE IF NOT EXISTS carts (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '', items TEXT NOT NULL DEFAULT '[]', total INTEGER NOT NULL DEFAULT 0, origin TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT (datetime('now')), reminded_at TEXT, reminders INTEGER NOT NULL DEFAULT 0)";
const CAMPAIGN_SQL = "CREATE TABLE IF NOT EXISTS shop_campaign (id INTEGER PRIMARY KEY CHECK (id = 1), label TEXT NOT NULL, heading TEXT NOT NULL, color TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL DEFAULT (datetime('now')))";
const DEFAULT_CAMPAIGN = { label: "Promoção", heading: "Ofertas Movisom", color: "#d70026", active: 1 };
const CART_OPTOUT_SQL = "CREATE TABLE IF NOT EXISTS cart_optout (email TEXT PRIMARY KEY, created_at TEXT NOT NULL DEFAULT (datetime('now')))";
const SETTINGS_SQL = "CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)";
const STAFF_SQL = "CREATE TABLE IF NOT EXISTS staff (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, role TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', rate INTEGER NOT NULL DEFAULT 0, inss REAL NOT NULL DEFAULT 0, code_h TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT (datetime('now')))";
const SHIFTS_SQL = "CREATE TABLE IF NOT EXISTS shifts (id INTEGER PRIMARY KEY AUTOINCREMENT, staff_id INTEGER NOT NULL, start_at TEXT NOT NULL, end_at TEXT, note TEXT NOT NULL DEFAULT '', src TEXT NOT NULL DEFAULT 'ponto')";
const PAYADJ_SQL = "CREATE TABLE IF NOT EXISTS payadj (staff_id INTEGER NOT NULL, month TEXT NOT NULL, bonus INTEGER NOT NULL DEFAULT 0, deduction INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', PRIMARY KEY (staff_id, month))";
const VISITS_SQL = "CREATE TABLE IF NOT EXISTS visits (day TEXT NOT NULL, h TEXT NOT NULL, views INTEGER NOT NULL DEFAULT 1, last_at INTEGER NOT NULL, device TEXT NOT NULL DEFAULT '', ref TEXT NOT NULL DEFAULT '', PRIMARY KEY (day, h))";
const VISITP_SQL = "CREATE TABLE IF NOT EXISTS visit_products (day TEXT NOT NULL, product_id INTEGER NOT NULL, views INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, product_id))";
let migrated = null;
async function migrate(env) {
  if (migrated) return migrated;
  const run = (async () => {
    const cols = await env.DB.prepare("PRAGMA table_info(orders)").all();
    const names = new Set(cols.results.map(c => c.name));
    if (!names.size) return false; // a loja ainda não foi preparada
    const add = [["customer_id", "INTEGER"], ["email", "TEXT NOT NULL DEFAULT ''"], ["track_url", "TEXT NOT NULL DEFAULT ''"], ["track_note", "TEXT NOT NULL DEFAULT ''"], ["stock_out", "INTEGER NOT NULL DEFAULT 0"], ["iban_asked_at", "TEXT"], ["ship", "INTEGER NOT NULL DEFAULT 0"]];
    for (const [name, def] of add) {
      if (names.has(name)) continue;
      try { await env.DB.prepare(`ALTER TABLE orders ADD COLUMN ${name} ${def}`).run(); }
      catch (e) { if (!/duplicate column/i.test(String(e && e.message))) throw e; }
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS customers (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', pw TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')), last_login TEXT)").run();
    await env.DB.prepare("CREATE INDEX IF NOT EXISTS orders_customer ON orders(customer_id)").run();
    {
      const ccols = await env.DB.prepare("PRAGMA table_info(customers)").all();
      for (const [name, def] of [["note", "TEXT NOT NULL DEFAULT ''"], ["blocked", "INTEGER NOT NULL DEFAULT 0"], ["tags", "TEXT NOT NULL DEFAULT '[]'"]]) {
        if (ccols.results.some(c => c.name === name)) continue;
        try { await env.DB.prepare(`ALTER TABLE customers ADD COLUMN ${name} ${def}`).run(); }
        catch (e) { if (!/duplicate column/i.test(String(e && e.message))) throw e; }
      }
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS subscribers (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1, source TEXT NOT NULL DEFAULT 'loja', created_at TEXT NOT NULL DEFAULT (datetime('now')))").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS newsletters (id INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT NOT NULL, body TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'rascunho', created_at TEXT NOT NULL DEFAULT (datetime('now')), sent_at TEXT, sent_count INTEGER NOT NULL DEFAULT 0)").run();
    const pcols = await env.DB.prepare("PRAGMA table_info(products)").all();
    if (!pcols.results.some(c => c.name === "stock")) {
      try { await env.DB.prepare("ALTER TABLE products ADD COLUMN stock INTEGER").run(); } // NULL = stock não controlado
      catch (e) { if (!/duplicate column/i.test(String(e && e.message))) throw e; }
    }
    {
      const ncols = await env.DB.prepare("PRAGMA table_info(newsletters)").all();
      if (ncols.results.length && !ncols.results.some(c => c.name === "products")) {
        try { await env.DB.prepare("ALTER TABLE newsletters ADD COLUMN products TEXT").run(); }
        catch (e) { if (!/duplicate column/i.test(String(e && e.message))) throw e; }
      }
    }
    if (!pcols.results.some(c => c.name === "photos")) {
      try { await env.DB.prepare("ALTER TABLE products ADD COLUMN photos TEXT").run(); } // JSON com as fotos extra (além da principal)
      catch (e) { if (!/duplicate column/i.test(String(e && e.message))) throw e; }
    }
    await env.DB.prepare(REVIEWS_SQL).run();
    await env.DB.prepare(SETTINGS_SQL).run();
    await env.DB.prepare(STAFF_SQL).run(); await env.DB.prepare(SHIFTS_SQL).run(); await env.DB.prepare(PAYADJ_SQL).run();
    await env.DB.prepare("CREATE INDEX IF NOT EXISTS shifts_staff ON shifts(staff_id, start_at)").run();
    for (const [tbl, col, def] of [["staff", "pay_mode", "TEXT NOT NULL DEFAULT 'dia'"], ["payadj", "food", "INTEGER NOT NULL DEFAULT 0"], ["payadj", "transport", "INTEGER NOT NULL DEFAULT 0"]]) {
      const cols = await env.DB.prepare(`PRAGMA table_info(${tbl})`).all();
      if (!cols.results.some(c => c.name === col)) {
        try { await env.DB.prepare(`ALTER TABLE ${tbl} ADD COLUMN ${col} ${def}`).run(); }
        catch (e) { if (!/duplicate column/i.test(String(e && e.message))) throw e; }
      }
    }
    // uma só vez: os funcionários que já existiam passam a descontar o INSS de 3 % (o valor passa a ser «por dia»)
    if (!(await env.DB.prepare("SELECT 1 FROM settings WHERE k = 'staff_inss3'").first())) {
      await env.DB.batch([env.DB.prepare("UPDATE staff SET inss = 3 WHERE inss = 0"), env.DB.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('staff_inss3', '1')")]);
    }
    // uma só vez: o banner de Natal que veio de origem passa a uma mensagem neutra (não mexe se o dono já o alterou)
    if (!(await env.DB.prepare("SELECT 1 FROM settings WHERE k = 'banner_neutral'").first())) {
      await env.DB.batch([
        env.DB.prepare("UPDATE banners SET title = 'Bem-vindo à Movisom', text = 'Tecnologia, electrodomésticos e acessórios em Benguela.', c1 = '#0b2136', c2 = '#0e7fb8', art = 'bag' WHERE title = 'Natal na Movisom' AND text = 'Ofertas de Natal em produtos seleccionados.'"),
        env.DB.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('banner_neutral', '1')")]);
    }
    await env.DB.prepare(CARTS_SQL).run();
    await env.DB.prepare(CAMPAIGN_SQL).run();
    await env.DB.prepare(CART_OPTOUT_SQL).run();
    await env.DB.batch([
      env.DB.prepare("UPDATE products SET category = 'Jogos, Consolas e Desporto' WHERE category = 'Jogos Consolas e Desporto'"),
      env.DB.prepare("UPDATE banners SET category = 'Jogos, Consolas e Desporto' WHERE category = 'Jogos Consolas e Desporto'"),
    ]).catch(() => {});
    await env.DB.prepare(VISITS_SQL).run();
    await env.DB.prepare(VISITP_SQL).run();
    await env.DB.prepare("CREATE INDEX IF NOT EXISTS reviews_product ON reviews(product_id)").run();
    return true;
  })();
  migrated = run.then(ok => { if (!ok) migrated = null; return ok; }, e => { migrated = null; throw e; });
  return migrated;
}

/* ---------- contas de clientes ---------- */
const PW_ITER = 100_000; // máximo que o Cloudflare permite
const CUSTOMER_DAYS = 30;
const b64 = bytes => btoa(String.fromCharCode(...bytes));
const unb64 = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));
async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `${PW_ITER}$${b64(salt)}$${b64(await pbkdf2(password, salt, PW_ITER))}`;
}
async function checkPassword(password, stored) {
  const [iter, salt, hash] = String(stored).split("$");
  const n = Number(iter);
  if (!n || n > 100_000 || !salt || !hash) return false;
  return safeEqual(b64(await pbkdf2(password, unb64(salt), n)), hash);
}
const DUMMY_PW = `${PW_ITER}$${b64(new Uint8Array(16))}$${b64(new Uint8Array(32))}`; // para o tempo de resposta ser igual quando o email não existe
const needSecret = env => { if (!secretOf(env)) throw new HttpError(503, "As contas ainda não estão disponíveis (falta a palavra-passe do painel no Cloudflare)."); };
const emailOf = v => {
  const e = String(v == null ? "" : v).trim().toLowerCase();
  if (e.length > 120 || !/^[^\s@<>"']{1,64}@[^\s@<>"']{1,100}\.[^\s@<>"']{2,}$/.test(e)) throw bad("Escreva um email válido");
  return e;
};
const pwOf = (v, label = "Palavra-passe") => {
  const p = String(v == null ? "" : v);
  if (p.length < 8) throw bad(`${label} tem de ter pelo menos 8 caracteres`);
  if (p.length > 100) throw bad(`${label} é demasiado longa`);
  return p;
};
const clientIp = request => request.headers.get("cf-connecting-ip") || "local";
async function throttleCheck(env, key, max) {
  await env.DB.prepare("DELETE FROM attempts WHERE ts < ?").bind(Date.now() - 15 * 60_000).run();
  const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM attempts WHERE ip = ?").bind(key).first();
  if (n.n >= max) throw new HttpError(429, "Demasiadas tentativas. Tente de novo dentro de 15 minutos.");
}
const throttleHit = (env, key) => env.DB.prepare("INSERT INTO attempts (ip, ts) VALUES (?, ?)").bind(key, Date.now()).run();

async function customerToken(env, c) {
  const exp = Date.now() + CUSTOMER_DAYS * 86400_000;
  return `c.${c.id}.${exp}.${b64url(await hmac(secretOf(env), `cust.${c.id}.${exp}.${c.pw.slice(-16)}`))}`;
}
const SUSPENDED = "A sua conta está suspensa. Fale connosco no WhatsApp: +244 944 507 331.";
async function currentCustomer(request, env, required = true) {
  const m = /^Bearer c\.(\d+)\.(\d+)\.([\w-]+)$/.exec(request.headers.get("authorization") || "");
  if (m && Number(m[2]) > Date.now() && secretOf(env)) {
    const c = await env.DB.prepare("SELECT * FROM customers WHERE id = ?").bind(Number(m[1])).first();
    if (c && await safeEqual(m[3], b64url(await hmac(secretOf(env), `cust.${c.id}.${m[2]}.${c.pw.slice(-16)}`)))) {
      if (c.blocked) { if (required) throw new HttpError(403, SUSPENDED); return null; }
      return c;
    }
  }
  if (required) throw new HttpError(401, "A sessão terminou. Entre de novo.");
  return null;
}
const pubCustomer = c => ({ id: c.id, name: c.name, email: c.email, phone: c.phone });
const session = async (env, c) => json({ token: await customerToken(env, c), customer: pubCustomer(c) });

async function register(request, env, ctx) {
  needSecret(env);
  const ip = "r:" + clientIp(request);
  await throttleCheck(env, ip, 6);
  const b = await readJson(request);
  const name = str(b.name, 100, "Nome", true), phone = str(b.phone, 30, "Telefone"), email = emailOf(b.email), pw = await hashPassword(pwOf(b.password));
  await throttleHit(env, ip);   // conta todas as tentativas (não deixa testar emails em massa)
  if (await env.DB.prepare("SELECT id FROM customers WHERE email = ?").bind(email).first()) throw new HttpError(409, "Já existe uma conta com este email. Entre com a sua palavra-passe.");
  let r;
  try { r = await env.DB.prepare("INSERT INTO customers (email, name, phone, pw, last_login) VALUES (?,?,?,?, datetime('now'))").bind(email, name, phone, pw).run(); }
  catch (e) { if (/unique/i.test(String(e && e.message))) throw new HttpError(409, "Já existe uma conta com este email. Entre com a sua palavra-passe."); throw e; }
  notifyEvent(env, ctx, "Novo cliente registado", `${name}${phone ? " · " + phone : ""}\n${email}`);
  return session(env, await env.DB.prepare("SELECT * FROM customers WHERE id = ?").bind(r.meta.last_row_id).first());
}
async function customerLogin(request, env) {
  needSecret(env);
  const b = await readJson(request);
  const email = String(b.email == null ? "" : b.email).trim().toLowerCase().slice(0, 120);
  const kIp = "l:" + clientIp(request), kMail = "m:" + email;
  await throttleCheck(env, kIp, 30); await throttleCheck(env, kMail, 8);
  const c = await env.DB.prepare("SELECT * FROM customers WHERE email = ?").bind(email).first();
  const ok = await checkPassword(String(b.password == null ? "" : b.password).slice(0, 100), c ? c.pw : DUMMY_PW);
  if (!c || !ok) { await throttleHit(env, kIp); await throttleHit(env, kMail); throw new HttpError(401, "Email ou palavra-passe errados"); }
  await env.DB.prepare("DELETE FROM attempts WHERE ip = ?").bind(kMail).run();
  if (c.blocked) throw new HttpError(403, SUSPENDED);
  await env.DB.prepare("UPDATE customers SET last_login = datetime('now') WHERE id = ?").bind(c.id).run();
  return session(env, c);
}
async function updateMe(request, env) {
  const c = await currentCustomer(request, env);
  const b = await readJson(request);
  const name = str(b.name, 100, "Nome", true), phone = str(b.phone, 30, "Telefone");
  await env.DB.prepare("UPDATE customers SET name = ?, phone = ? WHERE id = ?").bind(name, phone, c.id).run();
  return json({ customer: pubCustomer({ ...c, name, phone }) });
}
async function changePassword(request, env) {
  const c = await currentCustomer(request, env);
  await throttleCheck(env, "p:" + c.id, 8);
  const b = await readJson(request);
  if (!(await checkPassword(String(b.current == null ? "" : b.current).slice(0, 100), c.pw))) { await throttleHit(env, "p:" + c.id); throw new HttpError(401, "A palavra-passe actual está errada"); }
  const pw = await hashPassword(pwOf(b.next, "A nova palavra-passe"));
  await env.DB.prepare("UPDATE customers SET pw = ? WHERE id = ?").bind(pw, c.id).run();
  return session(env, { ...c, pw }); // as outras sessões terminam
}

// o que o cliente pode ver de uma encomenda (nunca o custo)
const publicOrder = (o, refunded = 0) => ({
  id: o.id, created_at: o.created_at, status: o.status, method: o.method, delivery: o.delivery, address: o.address,
  total: o.total, ship: o.ship || 0, refunded, track_url: o.track_url || "", track_note: o.track_note || "",
  items: parseJson(o.items, []).map(i => ({ name: i.name, opt: i.opt || "", qty: i.qty, price: i.price })),
});
async function myOrders(request, env) {
  const c = await currentCustomer(request, env);
  const [o, r] = await env.DB.batch([
    env.DB.prepare("SELECT * FROM orders WHERE customer_id = ? ORDER BY created_at DESC LIMIT 100").bind(c.id),
    env.DB.prepare("SELECT order_id, SUM(amount) AS a FROM refunds WHERE order_id IN (SELECT id FROM orders WHERE customer_id = ?) GROUP BY order_id").bind(c.id),
  ]);
  const back = new Map(r.results.map(x => [x.order_id, x.a]));
  return json({ orders: o.results.map(x => publicOrder(x, back.get(x.id) || 0)) });
}
const last9 = v => String(v == null ? "" : v).replace(/\D/g, "").slice(-9);
async function trackOrder(request, env) {
  const key = "t:" + clientIp(request);
  await throttleCheck(env, key, 12);
  const b = await readJson(request);
  const ref = String(b.ref == null ? "" : b.ref).trim().toUpperCase();
  const o = /^MOV-\d{6}-[A-Z0-9]{4}$/.test(ref) ? await env.DB.prepare("SELECT * FROM orders WHERE id = ?").bind(ref).first() : null;
  if (!o || last9(o.phone).length < 9 || last9(b.phone) !== last9(o.phone)) {
    await throttleHit(env, key);
    throw new HttpError(404, "Não encontrámos uma encomenda com esses dados. Confirme a referência e o telefone usado na encomenda.");
  }
  const r = await env.DB.prepare("SELECT COALESCE(SUM(amount), 0) AS a FROM refunds WHERE order_id = ?").bind(ref).first();
  return json({ order: publicOrder(o, r.a) });
}

/* ---------- catálogo público ---------- */
const parseJson = (s, fallback) => { try { return s ? JSON.parse(s) : fallback; } catch { return fallback; } };
const imgUrl = ref => (ref && ref.startsWith("i:") ? "/api/img/" + ref.slice(2) : ref);

let catalogCache = { at: 0, value: null }, catalogGen = 0;
async function catalog(env) {
  if (catalogCache.value && Date.now() - catalogCache.at < 1_000) return catalogCache.value;
  const gen = catalogGen;
  await migrate(env).catch(e => console.error("migrate", e));
  const [p, b, rv] = await env.DB.batch([
    env.DB.prepare("SELECT id,name,category,type,brand,price,icon,options,promo,photo,photos,stock FROM products WHERE active = 1 ORDER BY id"),
    env.DB.prepare("SELECT id,title,text,btn,category,c1,c2,art,image FROM banners WHERE active = 1 ORDER BY pos, id"),
    env.DB.prepare("SELECT product_id, COUNT(*) AS n, AVG(stars) AS a FROM reviews WHERE hidden = 0 GROUP BY product_id"),
  ]);
  const rated = new Map(rv.results.map(r => [r.product_id, [Math.round(r.a * 10) / 10, r.n]]));
  const value = {
    products: p.results.map(r => {
      const o = { id: r.id, name: r.name, category: r.category, type: r.type, brand: r.brand, price: r.price, icon: r.icon };
      const options = parseJson(r.options, null);
      if (options && options.length) o.options = options;
      if (r.promo) o.promo = r.promo;
      if (r.photo) o.photo = imgUrl(r.photo);
      const extra = photoList(r.photos); if (r.photo && extra.length) o.photos = extra.map(imgUrl);
      if (r.stock != null) o.stock = r.stock;            // só aparece quando o stock é controlado
      if (rated.has(r.id)) o.rating = rated.get(r.id);   // [média, número de avaliações]
      return o;
    }),
    banners: b.results.map(r => ({ ...r, image: imgUrl(r.image) })),
  };
  value.shipping = await shipConfig(env);
  try { // campanha da loja (rótulo dos descontos); sem linha guardada usa o texto por defeito
    const c = await env.DB.prepare("SELECT label, heading, color, active FROM shop_campaign WHERE id = 1").first();
    value.campaign = c ? { ...c, active: c.active ? 1 : 0 } : { ...DEFAULT_CAMPAIGN };
  } catch { value.campaign = { ...DEFAULT_CAMPAIGN }; }
  if (gen === catalogGen) catalogCache = { at: Date.now(), value };   // se o painel mudou algo entretanto, não guardar a versão antiga
  return value;
}
const dropCache = () => { catalogGen++; catalogCache = { at: 0, value: null }; };

async function servePage(request, env, path) {
  const url = new URL(request.url);
  const fwd = new Headers(request.headers); for (const h of ["if-none-match", "if-modified-since", "range"]) fwd.delete(h); // queremos sempre o ficheiro inteiro para lhe juntar o catálogo
  const res = await env.ASSETS.fetch(new Request(url.origin + path, { headers: fwd }));
  if (!res.ok) return res;
  if (path === "/admin.html") {
    const h = new Response(res.body, res);
    h.headers.set("cache-control", "no-store"); h.headers.set("x-robots-tag", "noindex, nofollow");
    return h;
  }
  let data;
  try { data = await catalog(env); } catch { data = null; }
  const out = new Response(res.body, res);
  out.headers.set("cache-control", "no-store");
  if (!data) return out;
  const script = `<script>window.__CATALOG=${JSON.stringify(data).replace(/</g, "\\u003c")};</script>`;
  const page = await new HTMLRewriter().on("head", { element(el) { el.append(script, { html: true }); } }).transform(out).arrayBuffer();
  // ETag = resumo da página já com o catálogo: se nada mudou, o telemóvel recebe só «304» (poupa ~550 KB de dados em cada visita); se mudou um preço ou stock, recebe a página nova
  const etag = '"' + hex(new Uint8Array(await crypto.subtle.digest("SHA-1", page))).slice(0, 24) + '"';
  const headers = { etag, "cache-control": "no-cache", "content-type": "text/html; charset=utf-8" };
  const inm = (request.headers.get("if-none-match") || "").split(",").map(x => x.trim().replace(/^W\//, ""));
  if (inm.includes(etag)) return new Response(null, { status: 304, headers });
  return new Response(page, { status: 200, headers });
}

/* ---------- imagens ---------- */
async function serveImage(env, id) {
  const row = await env.DB.prepare("SELECT mime, data FROM images WHERE id = ?").bind(id).first();
  if (!row) return fail(404, "Imagem não encontrada");
  const bin = Uint8Array.from(atob(row.data), c => c.charCodeAt(0));
  return new Response(bin, { headers: { "content-type": row.mime, "cache-control": "public, max-age=31536000, immutable" } });
}
async function saveImage(request, env) {
  const body = await readJson(request);
  const mime = String(body.mime || "");
  if (!/^image\/(jpeg|png|webp)$/.test(mime)) throw bad("Só são aceites JPG, PNG ou WebP");
  const data = String(body.data || "");
  if (!/^[A-Za-z0-9+/=]+$/.test(data) || data.length > 1_000_000) throw bad("Imagem inválida ou demasiado grande (máx. ~700 KB)");
  const id = randomId(16);
  await env.DB.prepare("INSERT INTO images (id, mime, data) VALUES (?, ?, ?)").bind(id, mime, data).run();
  return json({ id: "i:" + id, url: "/api/img/" + id });
}
async function dropOrphan(env, ref) {
  if (!ref || !ref.startsWith("i:")) return;
  const used = await env.DB.prepare("SELECT (SELECT COUNT(*) FROM products WHERE photo = ?1 OR photos LIKE '%\"' || ?1 || '\"%') + (SELECT COUNT(*) FROM banners WHERE image = ?1) AS n").bind(ref).first();
  if (!used.n) await env.DB.prepare("DELETE FROM images WHERE id = ?").bind(ref.slice(2)).run();
}

/* ---------- produtos ---------- */
function productFields(b) {
  let options = null, price = int(b.price, 0, 2_000_000_000, "Preço");
  if (Array.isArray(b.options) && b.options.length) {
    if (b.options.length > 30) throw bad("Opções a mais");
    const list = b.options.map(o => {
      if (!Array.isArray(o)) throw bad("Opção inválida");
      return [str(o[0], 60, "Nome da opção", true), int(o[1], 0, 2_000_000_000, "Preço da opção")];
    }).sort((x, y) => x[1] - y[1]);
    options = JSON.stringify(list);
    price = list[0][1]; // o preço "a partir de" é o da opção mais barata
  }
  const icon = str(b.icon || "bag", 20, "Ícone");
  if (!ICONS.test(icon)) throw bad("Ícone inválido");
  return {
    name: str(b.name, 160, "Nome", true),
    category: str(fixCat(b.category), 60, "Categoria", true),
    type: str(b.type, 80, "Tipo", true),
    brand: str(b.brand, 60, "Marca"),
    price,
    cost: int(b.cost ?? 0, 0, 2_000_000_000, "Custo"),
    icon, options,
    promo: int(b.promo ?? 0, 0, 90, "Desconto"),
    photo: imgRef(b.photo),
    photos: (() => {
      if (b.photos == null || b.photos === "") return null;
      if (!Array.isArray(b.photos)) throw bad("Fotos inválidas");
      const list = [...new Set(b.photos.map(imgRef).filter(Boolean))].filter(x => x !== imgRef(b.photo));
      if (list.length > MAX_PHOTOS - 1) throw bad(`No máximo ${MAX_PHOTOS} fotos por produto`);
      return list.length ? JSON.stringify(list) : null;
    })(),
    active: b.active === 0 || b.active === false ? 0 : 1,
    stock: b.stock == null || b.stock === "" ? null : int(b.stock, 0, 1_000_000, "Stock"),
  };
}
async function createProduct(request, env) {
  const f = productFields(await readJson(request));
  const max = await env.DB.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM products").first();
  const id = max.m + 1;
  await env.DB.prepare("INSERT INTO products (id,name,category,type,brand,price,cost,icon,options,promo,photo,photos,active,stock) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .bind(id, f.name, f.category, f.type, f.brand, f.price, f.cost, f.icon, f.options, f.promo, f.photo, f.photos, f.active, f.stock).run();
  dropCache();
  return json({ id });
}
async function updateProduct(request, env, id) {
  const old = await env.DB.prepare("SELECT photo, photos FROM products WHERE id = ?").bind(id).first();
  if (!old) throw new HttpError(404, "Produto não encontrado");
  const f = productFields(await readJson(request));
  await env.DB.prepare("UPDATE products SET name=?,category=?,type=?,brand=?,price=?,cost=?,icon=?,options=?,promo=?,photo=?,photos=?,active=?,stock=?,updated_at=datetime('now') WHERE id=?")
    .bind(f.name, f.category, f.type, f.brand, f.price, f.cost, f.icon, f.options, f.promo, f.photo, f.photos, f.active, f.stock, id).run();
  const keep = new Set([f.photo, ...photoList(f.photos)]);
  for (const ref of [old.photo, ...photoList(old.photos)]) if (ref && !keep.has(ref)) await dropOrphan(env, ref);
  dropCache();
  return json({ ok: true });
}
async function setStock(request, env, id) { // acerto rápido do stock no painel
  const b = await readJson(request);
  const stock = b.stock == null || b.stock === "" ? null : int(b.stock, 0, 1_000_000, "Stock");
  const r = await env.DB.prepare("UPDATE products SET stock = ?, updated_at = datetime('now') WHERE id = ?").bind(stock, id).run();
  if (!r.meta.changes) throw new HttpError(404, "Produto não encontrado");
  dropCache();
  return json({ ok: true });
}
async function deleteProduct(env, id) {
  const old = await env.DB.prepare("SELECT photo, photos FROM products WHERE id = ?").bind(id).first();
  await env.DB.batch([env.DB.prepare("DELETE FROM products WHERE id = ?").bind(id), env.DB.prepare("DELETE FROM reviews WHERE product_id = ?").bind(id)]);
  if (old) for (const ref of [old.photo, ...photoList(old.photos)]) await dropOrphan(env, ref);
  dropCache();
  return json({ ok: true });
}
async function bulkPromo(request, env) {
  const b = await readJson(request);
  const pct = int(b.pct, 0, 90, "Desconto");
  let where = "", args = [];
  if (Array.isArray(b.ids) && b.ids.length) {
    if (b.ids.length > 90) throw bad("Seleccione no máximo 90 produtos de cada vez");
    where = `WHERE id IN (${b.ids.map(() => "?").join(",")})`;
    args = b.ids.map(i => int(i, 1, 1e9, "ID"));
  } else if (b.category) {
    // compara sem vírgulas e sem maiúsculas/minúsculas, para apanhar também produtos gravados com o nome antigo da categoria
    where = "WHERE LOWER(REPLACE(category, ',', '')) = ?" + (b.brand ? " AND LOWER(brand) = LOWER(?)" : "");
    args = [str(b.category, 60, "Categoria").replace(/,/g, "").toLowerCase()].concat(b.brand ? [str(b.brand, 60, "Marca")] : []);
  } else if (b.all === true) {
    where = "";
  } else throw bad("Indique os produtos");
  const r = await env.DB.prepare(`UPDATE products SET promo = ?, updated_at = datetime('now') ${where}`).bind(pct, ...args).run();
  dropCache();
  return json({ ok: true, changed: r.meta?.changes ?? null });
}

/* ---------- banners ---------- */
function bannerFields(b) {
  return {
    title: str(b.title, 90, "Título"), text: str(b.text, 200, "Texto"), btn: str(b.btn, 40, "Botão"),
    category: str(fixCat(b.category) || "Todos", 60, "Categoria"),
    c1: colour(b.c1, "#0b2136"), c2: colour(b.c2, "#0369a1"),
    art: str(b.art, 20, "Desenho"), image: imgRef(b.image),
    active: b.active === 0 || b.active === false ? 0 : 1,
  };
}
async function createBanner(request, env) {
  const f = bannerFields(await readJson(request));
  if (!f.image && !f.title) throw bad("Escreva um título ou escolha uma imagem");
  const max = await env.DB.prepare("SELECT COALESCE(MAX(pos), 0) AS m FROM banners").first();
  const r = await env.DB.prepare("INSERT INTO banners (pos,title,text,btn,category,c1,c2,art,image,active) VALUES (?,?,?,?,?,?,?,?,?,?)")
    .bind(max.m + 1, f.title, f.text, f.btn, f.category, f.c1, f.c2, f.art, f.image, f.active).run();
  dropCache();
  return json({ id: r.meta.last_row_id });
}
async function updateBanner(request, env, id) {
  const old = await env.DB.prepare("SELECT image FROM banners WHERE id = ?").bind(id).first();
  if (!old) throw new HttpError(404, "Banner não encontrado");
  const f = bannerFields(await readJson(request));
  await env.DB.prepare("UPDATE banners SET title=?,text=?,btn=?,category=?,c1=?,c2=?,art=?,image=?,active=? WHERE id=?")
    .bind(f.title, f.text, f.btn, f.category, f.c1, f.c2, f.art, f.image, f.active, id).run();
  if (old.image !== f.image) await dropOrphan(env, old.image);
  dropCache();
  return json({ ok: true });
}
async function deleteBanner(env, id) {
  const old = await env.DB.prepare("SELECT image FROM banners WHERE id = ?").bind(id).first();
  await env.DB.prepare("DELETE FROM banners WHERE id = ?").bind(id).run();
  if (old) await dropOrphan(env, old.image);
  dropCache();
  return json({ ok: true });
}
async function orderBanners(request, env) {
  const b = await readJson(request);
  if (!Array.isArray(b.ids) || b.ids.length > 50) throw bad("Lista inválida");
  const ids = b.ids.map(i => int(i, 1, 1e9, "ID"));
  await env.DB.batch(ids.map((id, i) => env.DB.prepare("UPDATE banners SET pos = ? WHERE id = ?").bind(i + 1, id)));
  dropCache();
  return json({ ok: true });
}

/* ---------- encomendas ---------- */
// preço com desconto, arredondado como na loja
const discounted = (v, d) => d ? (v < 1000 ? Math.round(v * (1 - d / 100)) : Math.round(v * (1 - d / 100) / 100) * 100) : v;
/* preço mínimo de uma linha: o servidor refaz as contas das opções (tamanho, armazenamento, RAM…) com as mesmas regras da loja.
   Assim ninguém consegue encomendar «32 GB de RAM» ou «TV de 65 polegadas» ao preço da versão mais barata. */
const roundTo = (v, step = 5000) => Math.round(v / step) * step;
const clean = t => String(t == null ? "" : t).replace(/"/g, "\u2033");
function optionGroups(p) { // mesmas opções que a loja mostra (index.html · groupsOf); cada valor: [nome, acréscimo]
  const base = discounted(p.price, p.promo), g = [];
  const opts = parseJson(p.options, null);
  if (Array.isArray(opts) && opts.length) g.push({ label: "Tamanho", values: opts.map(o => [clean(o[0]), discounted(o[1], p.promo) - base]) });
  if (p.category === "Smartphones e Tablets" && p.type !== "Smartwatches") {
    const apple = p.brand === "Apple";
    const sizes = apple && p.type === "Tablets" ? [["64 GB", 0], ["256 GB", .35]] : apple ? [["128 GB", 0], ["256 GB", .14], ["512 GB", .32]] : [["64 GB", 0], ["128 GB", .12], ["256 GB", .28]];
    g.push({ label: "Armazenamento", values: sizes.map(([n, f]) => [n, roundTo(base * f)]) });
  }
  if (p.type === "Portáteis Casa e Escritório") {
    const mac = p.brand === "Apple";
    g.push(mac ? { label: "Chip", values: [["Apple M2", 0], ["Apple M3", roundTo(base * .12)]] } : { label: "Processador", values: [["Intel Core i3", 0], ["Intel Core i5", 70000], ["Intel Core i7", 160000]] });
    g.push({ label: "Memória RAM", values: mac ? [["8 GB", 0], ["16 GB", 80000], ["24 GB", 160000]] : [["8 GB", 0], ["16 GB", 40000], ["32 GB", 110000]] });
    g.push({ label: "Disco SSD", values: mac ? [["256 GB SSD", 0], ["512 GB SSD", 60000], ["1 TB SSD", 150000]] : [["256 GB SSD", 0], ["512 GB SSD", 30000], ["1 TB SSD", 85000]] });
    if (!mac) g.push({ label: "Placa gráfica", values: [["Integrada", 0], ["NVIDIA GeForce RTX 3050", 120000], ["NVIDIA GeForce RTX 4050", 190000]] });
  }
  return g;
}
function minPrice(p, opt) {
  const base = discounted(p.price, p.promo);
  if (!String(opt || "").trim()) return base;            // sem opção escolhida (carrinhos antigos): versão base, ao preço base
  const chosen = new Map(String(opt || "").split("; ").map(x => { const k = x.indexOf(": "); return k < 0 ? [x, ""] : [x.slice(0, k), x.slice(k + 2)]; }));
  let total = base;
  for (const g of optionGroups(p)) {
    if (!g.values.some(v => v[1] > 0)) continue;             // sem acréscimos nesta opção (ex.: cor)
    const v = g.values.find(x => x[0] === chosen.get(g.label));
    if (!v) throw new HttpError(422, `Escolha as opções de «${p.name}» e tente de novo.`);
    total += v[1];
  }
  return total;
}
async function buildItems(env, rawItems, online = false) {
  if (!Array.isArray(rawItems) || !rawItems.length || rawItems.length > 50) throw bad("Carrinho vazio ou demasiado grande");
  const ids = [...new Set(rawItems.map(i => int(i.id, 1, 1e9, "Produto")))];
  const rows = await env.DB.prepare(`SELECT id, name, cost, price, promo, active, category, type, brand, options FROM products WHERE id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all();
  const byId = new Map(rows.results.map(r => [r.id, r]));
  return rawItems.map(i => {
    const p = byId.get(Number(i.id));
    if (!p || (online && !p.active)) throw bad("Um dos produtos já não existe");
    const opt = str(i.opt, 200, "Opção");
    // encomendas da loja online: o preço enviado pelo cliente nunca pode ser inferior ao preço real (incluindo as opções escolhidas)
    if (online && int(i.price, 0, 2_000_000_000, "Preço") < minPrice(p, opt)) throw new HttpError(422, `O preço de «${p.name}» mudou. Actualize a página e tente de novo.`);
    return {
      id: p.id, name: online ? p.name : str(i.name || p.name, 200, "Nome do produto", true), opt,
      qty: int(i.qty, 1, 999, "Quantidade"), price: int(i.price, 0, 2_000_000_000, "Preço"), cost: p.cost,
    };
  });
}
const totalOf = items => items.reduce((t, i) => t + i.price * i.qty, 0);

/* ---------- custo de entrega (levantar na loja é sempre grátis) ---------- */
const DEFAULT_SHIP_FEE = 3000;
const isPickup = d => /^levantar/i.test(String(d || "").trim());
async function shipFee(env) {
  try {
    const r = await env.DB.prepare("SELECT v FROM settings WHERE k = 'ship_fee'").first();
    if (r) { const n = Number(r.v); if (Number.isInteger(n) && n >= 0 && n <= 10_000_000) return n; }
  } catch {}
  return DEFAULT_SHIP_FEE;
}
// configuração completa: custo base, "grátis a partir de" (0 = desligado) e zonas com custo próprio
async function shipConfig(env) {
  const cfg = { fee: await shipFee(env), free: 0, zones: [] };
  try {
    const rs = await env.DB.prepare("SELECT k, v FROM settings WHERE k IN ('ship_free','ship_zones')").all();
    for (const r of rs.results) {
      if (r.k === "ship_free") { const n = Number(r.v); if (Number.isInteger(n) && n >= 0 && n <= 1_000_000_000) cfg.free = n; }
      if (r.k === "ship_zones") {
        const z = parseJson(r.v, []);
        if (Array.isArray(z)) cfg.zones = z.filter(x => x && typeof x.name === "string" && x.name && Number.isInteger(x.fee) && x.fee >= 0 && x.fee <= 10_000_000).slice(0, 30).map(x => ({ name: x.name.slice(0, 40), fee: x.fee }));
      }
    }
  } catch {}
  return cfg;
}
const zoneKey = n => String(n || "").trim().toLowerCase();
// o servidor decide sempre: levantar = 0; acima do mínimo = 0; senão o custo da zona (ou o base)
function shipCalc(cfg, delivery, zone, goods) {
  if (isPickup(delivery)) return { ship: 0, zone: "" };
  const z = cfg.zones.find(x => zoneKey(x.name) === zoneKey(zone));
  if (cfg.free > 0 && goods >= cfg.free) return { ship: 0, zone: z ? z.name : "" };
  return { ship: z ? z.fee : cfg.fee, zone: z ? z.name : "" };
}
async function saveShipping(request, env) {
  const b = await readJson(request);
  const fee = int(b.fee, 0, 10_000_000, "Custo de entrega");
  const stmt = (k, v) => env.DB.prepare("INSERT INTO settings (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind(k, v);
  const ops = [stmt("ship_fee", String(fee))];
  if (b.free !== undefined) ops.push(stmt("ship_free", String(int(b.free, 0, 1_000_000_000, "Entrega grátis a partir de"))));
  if (b.zones !== undefined) {
    if (!Array.isArray(b.zones) || b.zones.length > 30) throw bad("No máximo 30 zonas de entrega");
    const seen = new Set(), zones = [];
    for (const z of b.zones) {
      const name = str(z && z.name, 40, "Nome da zona", true);
      if (seen.has(zoneKey(name))) throw bad("A zona «" + name + "» está repetida");
      seen.add(zoneKey(name));
      zones.push({ name, fee: int(z.fee, 0, 10_000_000, "Custo da zona «" + name + "»") });
    }
    ops.push(stmt("ship_zones", JSON.stringify(zones)));
  }
  await env.DB.batch(ops);
  dropCache(); // a loja mostra já o valor novo
  return json({ ok: true, ...(await shipConfig(env)) });
}

/* ---------- stock ---------- */
const qtyById = items => { const m = new Map(); for (const i of items) if (i && i.id) m.set(i.id, (m.get(i.id) || 0) + (i.qty || 0)); return m; };
// sign -1: os produtos saem do stock · +1: voltam. Produtos sem stock controlado (NULL) não mudam.
async function moveStock(env, items, sign) {
  const q = [...qtyById(items)].filter(([, n]) => n > 0);
  if (!q.length) return;
  await env.DB.batch(q.map(([id, n]) => env.DB.prepare("UPDATE products SET stock = MAX(0, stock + ?) WHERE id = ? AND stock IS NOT NULL").bind(sign * n, id)));
  dropCache();
}
// recusa a encomenda quando não há unidades suficientes ("back": o que esta encomenda já tinha reservado)
async function checkStock(env, items, back = []) {
  const want = qtyById(items), had = qtyById(back), ids = [...want.keys()];
  const rows = await env.DB.prepare(`SELECT id, name, stock FROM products WHERE stock IS NOT NULL AND id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all();
  for (const p of rows.results) {
    const free = p.stock + (had.get(p.id) || 0);
    if (want.get(p.id) > free) throw new HttpError(422, free > 0 ? `Só ${free === 1 ? "resta 1 unidade" : "restam " + free + " unidades"} de «${p.name}». Reduza a quantidade no carrinho.` : `«${p.name}» está esgotado. Retire-o do carrinho.`);
  }
}

async function customerOrder(request, env, url, ctx) {
  const b = await readJson(request);
  const ref = str(b.ref, 20, "Referência", true);
  if (!/^MOV-\d{6}-[A-Z0-9]{4}$/.test(ref)) throw bad("Referência inválida");
  const name = str(b.name, 100, "Nome", true), phone = str(b.phone, 30, "Telefone", true);
  const guestEmail = b.email ? emailOf(b.email) : ""; // opcional: para a loja poder pedir o IBAN numa devolução
  const ipKey = "o:" + clientIp(request);
  await throttleCheck(env, ipKey, 25); await throttleHit(env, ipKey);     // contra encomendas em massa a partir do mesmo sítio
  const items = await buildItems(env, b.items, true);
  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM orders WHERE phone = ? AND created_at > datetime('now','-1 hour')").bind(phone).first();
  if (recent.n >= 10) throw new HttpError(429, "Demasiadas encomendas seguidas");
  const existing = await env.DB.prepare("SELECT status, items, stock_out, phone, customer_id FROM orders WHERE id = ?").bind(ref).first();
  if (existing && existing.status !== "pendente") throw new HttpError(409, "Esta encomenda já foi processada");
  const cust0 = existing ? await currentCustomer(request, env, false).catch(() => null) : null;
  // a referência vem do navegador: só quem fez a encomenda (mesmo telefone ou mesma conta) a pode repetir/alterar
  if (existing && last9(existing.phone) !== last9(phone) && !(cust0 && existing.customer_id === cust0.id)) throw new HttpError(409, "Esta referência já foi usada. Actualize a página e tente de novo.");
  const reserved = existing && existing.stock_out ? parseJson(existing.items, []) : [];
  await checkStock(env, items, reserved);
  const cust = await currentCustomer(request, env, false).catch(() => null); // com sessão iniciada, a encomenda fica na conta
  const delivery0 = str(b.delivery, 60, "Entrega");
  const goods = totalOf(items);
  const sc = shipCalc(await shipConfig(env), delivery0, typeof b.zone === "string" ? b.zone.slice(0, 60) : "", goods);   // o servidor decide o custo: o valor do navegador não conta
  const ship = sc.ship, total = goods + ship;
  const delivery = sc.zone ? delivery0 + " · " + sc.zone : delivery0;
  const row = [name, phone, str(b.address, 300, "Morada"), str(b.method, 40, "Pagamento"), delivery, str(b.notes, 500, "Observações"), JSON.stringify(items), total, ship];
  if (existing) {
    await env.DB.prepare("UPDATE orders SET name=?,phone=?,address=?,method=?,delivery=?,notes=?,items=?,total=?,ship=?,customer_id=COALESCE(?,customer_id),email=COALESCE(?,email),stock_out=1 WHERE id=?").bind(...row, cust ? cust.id : null, cust ? cust.email : (guestEmail || null), ref).run();
    if (reserved.length) await moveStock(env, reserved, 1);
  } else {
    await env.DB.prepare("INSERT INTO orders (id,source,status,name,phone,address,method,delivery,notes,items,total,ship,customer_id,email,stock_out) VALUES (?, 'online','pendente',?,?,?,?,?,?,?,?,?,?,?,1)").bind(ref, ...row, cust ? cust.id : null, cust ? cust.email : guestEmail).run();
  }
  await moveStock(env, items, -1);
  await lowStockNotice(env, ctx, items);
  const cartMails = [...new Set([cust && cust.email, guestEmail].filter(Boolean))];
  if (cartMails.length) await env.DB.prepare(`DELETE FROM carts WHERE email IN (${cartMails.map(() => "?").join(",")})`).bind(...cartMails).run().catch(() => {}); // já encomendou: não lembrar
  if (!existing) { // aviso à loja (Telegram e/ou email), sem atrasar a resposta ao cliente
    const job = notifyOrder(env, { ref, name, phone, items, total, ship, method: row[3], delivery: row[4], address: row[2], notes: row[5] }, url.origin).catch(e => console.error("notify", e));
    if (ctx && ctx.waitUntil) ctx.waitUntil(job); else await job;
  }
  return json({ ok: true, ref, total, ship });
}
// avisa (Telegram/email) quando uma encomenda faz um produto ficar com stock baixo ou esgotado
async function lowStockNotice(env, ctx, items) {
  try {
    if (!(notifyWays(env).telegram || notifyWays(env).email)) return;
    const want = qtyById(items), ids = [...want.keys()];
    const rows = await env.DB.prepare(`SELECT id, name, stock FROM products WHERE stock IS NOT NULL AND stock <= ? AND id IN (${ids.map(() => "?").join(",")})`).bind(LOW_STOCK, ...ids).all();
    const lines = rows.results.filter(p => p.stock + want.get(p.id) > LOW_STOCK || (p.stock === 0 && want.get(p.id) > 0)).map(p => p.stock === 0 ? `Esgotado: ${p.name}` : `Stock baixo: ${p.name} (${p.stock} ${p.stock === 1 ? "unidade" : "unidades"})`);
    if (lines.length) notifyEvent(env, ctx, "Stock a acabar", lines.join("\n"));
  } catch (e) { console.error("stock-notice", e); }
}
function newRef() {
  const d = new Date(Date.now() + 3600_000); // Angola: UTC+1
  const day = String(d.getUTCFullYear()).slice(2) + String(d.getUTCMonth() + 1).padStart(2, "0") + String(d.getUTCDate()).padStart(2, "0");
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  return "MOV-" + day + "-" + Array.from(crypto.getRandomValues(new Uint8Array(4)), x => chars[x % chars.length]).join("");
}
async function shopSale(request, env) {
  const b = await readJson(request);
  const items = await buildItems(env, b.items);
  const status = STATUSES.includes(b.status) ? b.status : "pago";
  const id = newRef();
  await env.DB.prepare("INSERT INTO orders (id,source,status,name,phone,address,method,delivery,notes,items,total,paid_at,stock_out) VALUES (?, 'loja', ?, ?, ?, '', ?, 'Na loja', ?, ?, ?, ?, ?)")
    .bind(id, status, str(b.name, 100, "Nome"), str(b.phone, 30, "Telefone"), str(b.method || "loja", 40, "Pagamento"), str(b.notes, 500, "Observações"),
      JSON.stringify(items), totalOf(items), status === "pago" || status === "entregue" ? new Date().toISOString().slice(0, 19).replace("T", " ") : null, status === "cancelado" ? 0 : 1).run();
  if (status !== "cancelado") await moveStock(env, items, -1);
  return json({ ok: true, id });
}
async function patchOrder(request, env, id) {
  const b = await readJson(request);
  const o = await env.DB.prepare("SELECT status, paid_at, items, stock_out FROM orders WHERE id = ?").bind(id).first();
  if (!o) throw new HttpError(404, "Encomenda não encontrada");
  const status = b.status === undefined ? o.status : b.status;
  if (!STATUSES.includes(status)) throw bad("Estado inválido");
  if (status === "cancelado") {
    const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM refunds WHERE order_id = ?").bind(id).first();
    if (r.n) throw bad("Esta encomenda já tem devoluções; não pode ser cancelada");
  }
  const paidAt = (status === "pago" || status === "entregue") ? (o.paid_at || new Date().toISOString().slice(0, 19).replace("T", " ")) : null;
  let trackUrl = null;
  if (b.track_url !== undefined) {
    trackUrl = String(b.track_url == null ? "" : b.track_url).trim();
    if (trackUrl && !/^https?:\/\/[^\s<>"']{3,400}$/i.test(trackUrl)) throw bad("O link de rastreio tem de começar por http:// ou https://");
  }
  // stock: cancelar devolve os produtos; reactivar uma encomenda cancelada volta a tirá-los
  let stockOut = o.stock_out ? 1 : 0;
  if (status === "cancelado" && stockOut) { await moveStock(env, parseJson(o.items, []), 1); stockOut = 0; }
  else if (status !== "cancelado" && o.status === "cancelado" && !stockOut) { await moveStock(env, parseJson(o.items, []), -1); stockOut = 1; }
  const email = b.email === undefined ? null : (String(b.email).trim() === "" ? "" : emailOf(b.email)); // "" apaga · null não mexe
  await env.DB.prepare("UPDATE orders SET status = ?, paid_at = ?, stock_out = ?, notes = COALESCE(?, notes), track_url = COALESCE(?, track_url), track_note = COALESCE(?, track_note), email = COALESCE(?, email), iban_asked_at = CASE WHEN ? THEN datetime('now') ELSE iban_asked_at END WHERE id = ?")
    .bind(status, paidAt, stockOut, b.notes === undefined ? null : str(b.notes, 500, "Observações"), trackUrl, b.track_note === undefined ? null : str(b.track_note, 300, "Nota de rastreio"), email, b.iban_asked === true ? 1 : 0, id).run();
  return json({ ok: true });
}
async function deleteOrder(env, id) {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM refunds WHERE order_id = ?").bind(id).first();
  if (r.n) throw bad("Esta encomenda tem devoluções registadas e não pode ser apagada");
  const o = await env.DB.prepare("SELECT status, items, stock_out FROM orders WHERE id = ?").bind(id).first();
  await env.DB.prepare("DELETE FROM orders WHERE id = ?").bind(id).run();
  if (o && o.stock_out && o.status === "pendente") await moveStock(env, parseJson(o.items, []), 1); // nunca saiu da loja
  return json({ ok: true });
}
async function refund(request, env, id) {
  const b = await readJson(request);
  const o = await env.DB.prepare("SELECT status, total, items, stock_out FROM orders WHERE id = ?").bind(id).first();
  if (!o) throw new HttpError(404, "Encomenda não encontrada");
  if (o.status !== "pago" && o.status !== "entregue") throw bad("Só se pode devolver dinheiro de encomendas pagas");
  const amount = int(b.amount, 1, 2_000_000_000, "Valor");
  const done = await env.DB.prepare("SELECT amount, items FROM refunds WHERE order_id = ?").bind(id).all();
  const refunded = done.results.reduce((t, r) => t + r.amount, 0);
  if (refunded + amount > o.total) throw bad(`O valor excede o que falta devolver (${o.total - refunded} Kz)`);
  const items = parseJson(o.items, []);
  const taken = new Map(); // quantidade já devolvida por linha
  for (const r of done.results) for (const it of parseJson(r.items, [])) taken.set(it.i, (taken.get(it.i) || 0) + it.qty);
  let costBack = 0; const lines = [];
  if (Array.isArray(b.items)) for (const it of b.items) {
    const i = int(it.i, 0, items.length - 1, "Linha"), qty = int(it.qty, 0, 999, "Quantidade");
    if (!qty) continue;
    if ((taken.get(i) || 0) + qty > items[i].qty) throw bad("Quantidade devolvida superior à comprada");
    lines.push({ i, qty });
    if (b.returned === true) costBack += (items[i].cost || 0) * qty;
  }
  const r = await env.DB.prepare("INSERT INTO refunds (order_id, amount, cost_back, reason, items) VALUES (?,?,?,?,?)")
    .bind(id, amount, costBack, str(b.reason, 300, "Motivo"), JSON.stringify(lines)).run();
  if (b.returned === true && o.stock_out) await moveStock(env, lines.map(l => ({ id: items[l.i].id, qty: l.qty })), 1); // os produtos voltaram à loja
  return json({ ok: true, id: r.meta.last_row_id, cost_back: costBack });
}

/* ---------- devolução: pedir o IBAN ao cliente por email ---------- */
async function askIban(request, env, id) {
  if (!(env.RESEND_API_KEY && env.NEWSLETTER_FROM)) throw bad("O envio automático de email ainda não está ligado. Use «Abrir no meu email».");
  const b = await readJson(request);
  const o = await env.DB.prepare("SELECT id, email FROM orders WHERE id = ?").bind(id).first();
  if (!o) throw new HttpError(404, "Encomenda não encontrada");
  const to = emailOf(b.email || o.email);
  const subject = str(b.subject, 150, "Assunto", true).replace(/\s+/g, " "), text = freeText(b.body, 3000, "Mensagem");
  if (!text) throw bad("Escreva a mensagem");
  const paras = text.split(/\n{2,}/).map(p => `<p style="margin:0 0 14px">${p.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])).replace(/\n/g, "<br>")}</p>`).join("");
  const replyTo = String(env.ORDER_EMAIL || "capimovisom@gmail.com").split(",")[0].trim();
  let r;
  try {
    r = await mailSend(env, { from: env.NEWSLETTER_FROM, to: [to], reply_to: replyTo, subject, text, html: `<div style="font:16px/1.5 Arial,sans-serif;color:#0b2136;max-width:560px">${paras}</div>` }, 8000);
  } catch { throw new HttpError(502, "Não foi possível contactar o serviço de email. Tente de novo."); }
  if (!r.ok) throw mailFail(r);
  await env.DB.prepare("UPDATE orders SET email = CASE WHEN email = '' THEN ? ELSE email END, iban_asked_at = datetime('now') WHERE id = ?").bind(to, id).run();
  return json({ ok: true, to });
}

/* ---------- despesas ---------- */
function expenseFields(b) {
  const date = str(b.date, 10, "Data", true);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw bad("Data inválida");
  return [date, str(b.description, 160, "Descrição", true), str(b.category || "Outros", 40, "Categoria"), int(b.amount, 1, 2_000_000_000, "Valor")];
}
async function createExpense(request, env) {
  const r = await env.DB.prepare("INSERT INTO expenses (date, description, category, amount) VALUES (?,?,?,?)").bind(...expenseFields(await readJson(request))).run();
  return json({ id: r.meta.last_row_id });
}
async function updateExpense(request, env, id) {
  await env.DB.prepare("UPDATE expenses SET date=?, description=?, category=?, amount=? WHERE id=?").bind(...expenseFields(await readJson(request)), id).run();
  return json({ ok: true });
}

/* ---------- primeira preparação da base de dados ---------- */
const statements = sql => sql.split(/;\s*\n/).map(x => x.replace(/^(\s*--[^\n]*\n)+/g, "").trim()).filter(Boolean);
async function setup(request, env) {
  const b = await readJson(request).catch(() => ({}));
  for (const s of statements(SCHEMA)) await env.DB.prepare(s).run();
  let seeded = 0;
  if (b.seed === true) {
    const n = await env.DB.prepare("SELECT (SELECT COUNT(*) FROM products) + (SELECT COUNT(*) FROM banners) AS n").first();
    if (n.n > 0) throw bad("A loja já tem produtos ou banners. Os dados de exemplo só se carregam numa loja vazia.");
    const list = statements(SEED);
    for (let i = 0; i < list.length; i += 40) await env.DB.batch(list.slice(i, i + 40).map(s => env.DB.prepare(s)));
    seeded = list.length;
  }
  dropCache();
  migrated = null;
  await migrate(env);
  return json({ ok: true, seeded });
}

/* ---------- painel: tudo de uma vez ---------- */
async function adminData(env) {
  try { await env.DB.prepare("SELECT 1 FROM products LIMIT 1").first(); }
  catch { return json({ error: "A base de dados ainda está vazia.", setup: true }, 503); }
  const [p, b, o, r, e, cu, su, nl, rv, ca, sf, sh, pa] = await env.DB.batch([
    env.DB.prepare("SELECT * FROM products ORDER BY id"),
    env.DB.prepare("SELECT * FROM banners ORDER BY pos, id"),
    env.DB.prepare("SELECT * FROM orders ORDER BY created_at DESC LIMIT 3000"),
    env.DB.prepare("SELECT * FROM refunds ORDER BY created_at DESC"),
    env.DB.prepare("SELECT * FROM expenses ORDER BY date DESC, id DESC"),
    env.DB.prepare(`SELECT c.id, c.email, c.name, c.phone, c.note, c.tags, c.blocked, c.created_at, c.last_login,
      (SELECT COUNT(*) FROM orders o WHERE o.customer_id = c.id) AS orders,
      (SELECT COALESCE(SUM(o.total), 0) FROM orders o WHERE o.customer_id = c.id AND o.status IN ('pago','entregue'))
        - (SELECT COALESCE(SUM(f.amount), 0) FROM refunds f JOIN orders o2 ON o2.id = f.order_id WHERE o2.customer_id = c.id) AS spent,
      (SELECT MAX(o.created_at) FROM orders o WHERE o.customer_id = c.id) AS last_order,
      (SELECT COUNT(*) FROM reviews r WHERE r.customer_id = c.id) AS reviews,
      (SELECT s.active FROM subscribers s WHERE s.email = c.email) AS news
    FROM customers c ORDER BY c.id DESC LIMIT 2000`),
    env.DB.prepare("SELECT id, email, name, active, source, created_at FROM subscribers ORDER BY id DESC LIMIT 5000"),
    env.DB.prepare("SELECT id, subject, body, products, status, created_at, sent_at, sent_count FROM newsletters ORDER BY id DESC LIMIT 200"),
    env.DB.prepare("SELECT r.id, r.product_id, r.name, r.stars, r.text, r.rec, r.verified, r.hidden, r.reply, r.created_at, c.email AS email, (SELECT name FROM products p WHERE p.id = r.product_id) AS product FROM reviews r LEFT JOIN customers c ON c.id = r.customer_id ORDER BY r.id DESC LIMIT 2000"),
    env.DB.prepare("SELECT id, email, name, items, total, updated_at, reminded_at, reminders FROM carts ORDER BY updated_at DESC LIMIT 500"),
    env.DB.prepare("SELECT id, name, role, phone, rate, pay_mode, inss, active, created_at FROM staff ORDER BY active DESC, name COLLATE NOCASE"),
    env.DB.prepare("SELECT id, staff_id, start_at, end_at, note, src FROM shifts WHERE start_at >= ? ORDER BY start_at DESC LIMIT 6000").bind(new Date(Date.now() - 400 * 86400_000).toISOString()),
    env.DB.prepare("SELECT staff_id, month, bonus, food, transport, deduction, note FROM payadj")
  ]);
  return json({
    products: p.results.map(x => ({ ...x, options: parseJson(x.options, []), photos: photoList(x.photos) })),
    banners: b.results,
    orders: o.results.map(x => ({ ...x, items: parseJson(x.items, []) })),
    refunds: r.results.map(x => ({ ...x, items: parseJson(x.items, []) })),
    expenses: e.results,
    customers: cu.results.map(x => ({ ...x, tags: photoList(x.tags) })),
    subscribers: su.results,
    newsletters: nl.results.map(x => ({ ...x, products: parseJson(x.products, []) })),
    reviews: rv.results,
    carts: ca.results.map(x => ({ ...x, items: parseJson(x.items, []) })),
    mail: mailInfo(env),
    staff: sf.results, shifts: sh.results, payadj: pa.results,
    notify: notifyWays(env),
  });
}

/* ---------- clientes (painel) ---------- */
async function adminCustomerPassword(request, env, id) {
  const b = await readJson(request);
  const pw = await hashPassword(pwOf(b.password, "A nova palavra-passe"));
  const r = await env.DB.prepare("UPDATE customers SET pw = ? WHERE id = ?").bind(pw, id).run();
  if (!r.meta.changes) throw new HttpError(404, "Cliente não encontrado");
  return json({ ok: true });
}
const tagsOf = v => {
  if (v == null) return null;
  if (!Array.isArray(v)) throw new HttpError(400, "Etiquetas inválidas");
  const out = [];
  for (const t of v) {
    const x = String(t == null ? "" : t).trim().replace(/\s+/g, " ");
    if (!x) continue;
    if (x.length > 20 || /[<>"]/.test(x)) throw new HttpError(400, "Etiqueta inválida (máximo 20 letras, sem < > \")");
    if (!out.some(y => y.toLowerCase() === x.toLowerCase())) out.push(x);
  }
  if (out.length > 6) throw new HttpError(400, "No máximo 6 etiquetas por cliente");
  return out;
};
async function adminCreateCustomer(request, env) {
  needSecret(env);
  const b = await readJson(request);
  const name = str(b.name, 100, "Nome", true), phone = str(b.phone, 30, "Telefone"), note = str(b.note, 1000, "Nota"), email = emailOf(b.email);
  const tags = tagsOf(b.tags) || [];
  const pw = await hashPassword(pwOf(b.password, "A palavra-passe temporária"));
  if (await env.DB.prepare("SELECT id FROM customers WHERE email = ?").bind(email).first()) throw new HttpError(409, "Já existe uma conta com este email.");
  let r;
  try { r = await env.DB.prepare("INSERT INTO customers (email, name, phone, pw, note, tags) VALUES (?,?,?,?,?,?)").bind(email, name, phone, pw, note, JSON.stringify(tags)).run(); }
  catch (e) { if (/unique/i.test(String(e && e.message))) throw new HttpError(409, "Já existe uma conta com este email."); throw e; }
  return json({ ok: true, id: r.meta.last_row_id });
}
async function adminPatchCustomer(request, env, id) {
  const b = await readJson(request);
  const c = await env.DB.prepare("SELECT id FROM customers WHERE id = ?").bind(id).first();
  if (!c) throw new HttpError(404, "Cliente não encontrado");
  const name = str(b.name, 100, "Nome"), phone = str(b.phone, 30, "Telefone"), note = str(b.note, 1000, "Nota");
  const blocked = b.blocked ? 1 : 0, tags = tagsOf(b.tags);
  await env.DB.prepare("UPDATE customers SET name = ?, phone = ?, note = ?, blocked = ?, tags = COALESCE(?, tags) WHERE id = ?").bind(name, phone, note, blocked, tags ? JSON.stringify(tags) : null, id).run();
  return json({ ok: true });
}
async function adminDeleteCustomer(env, id) {
  await env.DB.batch([
    env.DB.prepare("UPDATE orders SET customer_id = NULL WHERE customer_id = ?").bind(id), // as encomendas ficam
    env.DB.prepare("DELETE FROM customers WHERE id = ?").bind(id),
  ]);
  return json({ ok: true });
}

/* ---------- newsletter ---------- */
const NEWS_MAX_WEEK = 3; // prometido aos clientes: no máximo 3 emails por semana
const unsubToken = async (env, email) => b64url(await hmac(secretOf(env), "nl:" + email)).slice(0, 24);
const esc = t => String(t).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const page = (title, inner) => new Response(`<!doctype html><html lang="pt"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>body{font:17px/1.5 system-ui,sans-serif;background:#f1f5f9;margin:0;display:grid;place-items:center;min-height:100vh;padding:16px}main{background:#fff;max-width:440px;padding:28px;border-radius:16px;box-shadow:0 6px 24px #0002}h1{font-size:22px;margin:0 0 10px}button,a.b{display:inline-block;background:#0369a1;color:#fff;border:0;border-radius:10px;padding:12px 20px;font:inherit;font-weight:700;text-decoration:none;cursor:pointer}</style></head><body><main>${inner}</main></body></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });

async function subscribe(request, env, ctx) {
  needSecret(env);
  const ip = "n:" + clientIp(request);
  await throttleCheck(env, ip, 10);
  const b = await readJson(request);
  const email = emailOf(b.email), name = str(b.name, 100, "Nome");
  if (b.consent !== true) throw bad("Tem de aceitar receber novidades e ofertas.");
  await throttleHit(env, ip);
  const ex = await env.DB.prepare("SELECT id FROM subscribers WHERE email = ?").bind(email).first();
  if (ex) await env.DB.prepare("UPDATE subscribers SET active = 1, name = CASE WHEN ?2 <> '' THEN ?2 ELSE name END WHERE id = ?1").bind(ex.id, name).run();
  else { await env.DB.prepare("INSERT INTO subscribers (email, name, source) VALUES (?,?, 'loja')").bind(email, name).run(); notifyEvent(env, ctx, "Nova subscrição na newsletter", `${name ? name + " · " : ""}${email}`); }
  return json({ ok: true }); // mesma resposta, exista ou não: não revela quem já está inscrito
}
async function unsubscribe(request, env, url) {
  if (!secretOf(env)) return page("Newsletter", "<h1>Indisponível</h1><p>Tente mais tarde.</p>");
  let email, t;
  if (request.method === "POST") { try { const f = await request.formData(); email = String(f.get("e") || ""); t = String(f.get("t") || ""); } catch { email = ""; t = ""; } }
  else { email = url.searchParams.get("e") || ""; t = url.searchParams.get("t") || ""; }
  email = email.trim().toLowerCase();
  if (!email || !(await safeEqual(t, await unsubToken(env, email)))) return page("Newsletter", "<h1>Ligação inválida</h1><p>Esta ligação não é válida. Responda ao email da Movisom e retiramos o seu endereço.</p>");
  if (request.method !== "POST") return page("Newsletter", `<h1>Cancelar a newsletter?</h1><p>Deixa de receber as ofertas da Movisom Angola em <b>${esc(email)}</b>.</p><form method="post" action="/api/newsletter/unsubscribe"><input type="hidden" name="e" value="${esc(email)}"><input type="hidden" name="t" value="${esc(t)}"><button>Sim, cancelar</button></form>`);
  await env.DB.prepare("UPDATE subscribers SET active = 0 WHERE email = ?").bind(email).run();
  return page("Newsletter", "<h1>Feito ✓</h1><p>Não vai receber mais a newsletter da Movisom Angola. Pode voltar a inscrever-se quando quiser na nossa loja.</p>");
}

async function addSubscriber(request, env) {
  const b = await readJson(request);
  const email = emailOf(b.email), name = str(b.name, 100, "Nome");
  try { await env.DB.prepare("INSERT INTO subscribers (email, name, source) VALUES (?,?, 'painel')").bind(email, name).run(); }
  catch (e) { if (/unique/i.test(String(e && e.message))) throw new HttpError(409, "Este email já está na lista."); throw e; }
  return json({ ok: true });
}
async function patchSubscriber(request, env, id) {
  const b = await readJson(request);
  const r = await env.DB.prepare("UPDATE subscribers SET active = ? WHERE id = ?").bind(b.active ? 1 : 0, id).run();
  if (!r.meta.changes) throw new HttpError(404, "Subscritor não encontrado");
  return json({ ok: true });
}
async function bulkSubscribers(request, env) {
  const b = await readJson(request);
  await env.DB.prepare("UPDATE subscribers SET active = ?").bind(b.active ? 1 : 0).run();
  return json({ ok: true });
}
const newsText = (v, max, label, required) => {
  const s = v == null ? "" : String(v).replace(/\r\n?/g, "\n").trim();
  if (required && !s) throw bad(`${label} é obrigatório`);
  if (s.length > max) throw bad(`${label} é demasiado longo`);
  return s;
};
async function saveNewsletter(request, env, id) {
  const b = await readJson(request);
  const subject = newsText(b.subject, 150, "O assunto", true).replace(/\n/g, " "), body = newsText(b.body, 20000, "O texto", true);
  const products = JSON.stringify(newsProducts(b.products));
  if (id) {
    const r = await env.DB.prepare("UPDATE newsletters SET subject = ?, body = ?, products = ? WHERE id = ?").bind(subject, body, products, id).run();
    if (!r.meta.changes) throw new HttpError(404, "Newsletter não encontrada");
    return json({ ok: true, id });
  }
  const r = await env.DB.prepare("INSERT INTO newsletters (subject, body, products) VALUES (?,?,?)").bind(subject, body, products).run();
  return json({ ok: true, id: r.meta.last_row_id });
}
async function deleteNewsletter(env, id) { await env.DB.prepare("DELETE FROM newsletters WHERE id = ?").bind(id).run(); return json({ ok: true }); }
async function markNewsletterSent(request, env, id) {
  const b = await readJson(request);
  const n = int(b.count == null ? 0 : b.count, 0, 1e6, "Número de envios");
  const r = await env.DB.prepare("UPDATE newsletters SET status = 'enviada', sent_at = datetime('now'), sent_count = ? WHERE id = ?").bind(n, id).run();
  if (!r.meta.changes) throw new HttpError(404, "Newsletter não encontrada");
  return json({ ok: true });
}
const newsProducts = v => {
  if (v == null) return [];
  if (!Array.isArray(v)) throw bad("Produtos inválidos");
  const ids = [...new Set(v.map(x => Number(x)).filter(x => Number.isInteger(x) && x > 0))];
  if (ids.length > 6) throw bad("No máximo 6 produtos por newsletter");
  return ids;
};
const nameOf = n => (String(n || "").trim().split(/\s+/)[0] || "").slice(0, 40);
const personal = (text, name) => text.replace(/\{nome\}/gi, nameOf(name) || "cliente");
// **negrito**, linhas «- item» e [texto do botão](https://...) – primeiro escapa tudo, depois formata (seguro)
function richText(body) {
  const inline = t => esc(t)
    .replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>")
    .replace(/(^|[\s(])(https?:\/\/[^\s<]+)/g, '$1<a href="$2" style="color:#0369a1">$2</a>');
  return body.split(/\n{2,}/).map(par => {
    const lines = par.split("\n");
    const btn = /^\[([^\]\n]{1,60})\]\((https:\/\/[^\s)"'<>]+)\)$/.exec(par.trim());
    if (btn) return `<p style="margin:18px 0;text-align:center"><a href="${esc(btn[2])}" style="background:#0369a1;color:#fff;text-decoration:none;font-weight:700;padding:13px 26px;border-radius:999px;display:inline-block">${esc(btn[1])}</a></p>`;
    if (lines.every(l => /^\s*[-•]\s+/.test(l))) return `<ul style="margin:0 0 14px;padding-left:22px">${lines.map(l => `<li style="margin:0 0 6px">${inline(l.replace(/^\s*[-•]\s+/, ""))}</li>`).join("")}</ul>`;
    return `<p style="margin:0 0 14px">${lines.map(inline).join("<br>")}</p>`;
  }).join("");
}
const plainText = body => body.replace(/\[([^\]\n]+)\]\((https:\/\/[^\s)]+)\)/g, "$1: $2").replace(/\*\*([^*\n]+)\*\*/g, "$1");
async function newsProductRows(env, ids) {
  if (!ids.length) return [];
  const rows = (await env.DB.prepare(`SELECT id, name, price, promo, options, photo FROM products WHERE active = 1 AND id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all()).results;
  return ids.map(i => rows.find(r => r.id === i)).filter(Boolean).map(r => {
    const opts = parseJson(r.options, []), base = opts.length ? Math.min(...opts.map(o => Number(o[1]) || r.price)) : r.price;
    return { id: r.id, name: r.name, from: opts.length > 1, price: discounted(base, r.promo), old: r.promo ? base : 0, promo: r.promo, photo: r.photo && r.photo.startsWith("i:") ? "/api/img/" + r.photo.slice(2) : "" };
  });
}
function mailHtml(n, unsubUrl, o = {}) {
  const origin = o.origin || "", rows = o.products || [];
  const body = personal(n.body, o.name);
  const cards = rows.length ? `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:6px 0 10px">${rows.map(r => `<tr><td style="padding:10px 0;border-top:1px solid #e3eaf1">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr>
      <td width="92" valign="top">${r.photo ? `<img src="${esc(origin + r.photo)}" width="80" height="80" alt="" style="display:block;width:80px;height:80px;object-fit:contain;border-radius:10px;background:#f3f7fb">` : `<div style="width:80px;height:80px;border-radius:10px;background:#eaf3fb"></div>`}</td>
      <td valign="top"><div style="font-weight:700;color:#0b2136">${esc(r.name)}</div>
        <div style="margin:4px 0 8px">${r.promo ? `<span style="background:#d8352a;color:#fff;border-radius:999px;font-size:12px;font-weight:700;padding:2px 8px">-${r.promo}%</span> <span style="text-decoration:line-through;color:#7a8a99;font-size:13px">${kz(r.old)}</span><br>` : ""}<b style="font-size:17px;color:#0369a1">${r.from ? "a partir de " : ""}${kz(r.price)}</b> <span style="font-size:12px;color:#5b6b7a">IVA incluído</span></div>
        <a href="${esc(origin)}/" style="color:#0369a1;font-weight:700;text-decoration:none">Ver na loja →</a></td></tr></table></td></tr>`).join("")}</table>` : "";
  return `<div style="background:#f3f7fb;padding:16px 8px"><div style="font:16px/1.55 Arial,sans-serif;color:#0b2136;max-width:560px;margin:auto;background:#fff;border-radius:16px;overflow:hidden">
    <div style="background:linear-gradient(135deg,#0b2136,#0369a1);color:#fff;padding:18px 24px"><div style="font-size:13px;letter-spacing:.08em;text-transform:uppercase;opacity:.85">Movisom Angola</div><div style="font-size:22px;font-weight:700;margin-top:4px">${esc(personal(n.subject, o.name))}</div></div>
    <div style="padding:22px 24px 8px">${richText(body)}${cards}</div>
    <div style="padding:0 24px 22px"><hr style="border:0;border-top:1px solid #dde4ea;margin:12px 0 16px"><p style="font-size:12px;color:#5b6b7a;margin:0">Movisom Angola · Avenida Dr. António Agostinho Neto, n.º 89/91, Benguela · +244 944 507 331<br>Recebe este email porque se inscreveu na nossa loja. <a href="${esc(unsubUrl)}" style="color:#5b6b7a">Cancelar a newsletter</a></p></div></div></div>`;
}
function mailText(n, link, rows, o = {}) {
  return personal(plainText(n.body), o.name) + (rows.length ? "\n\n" + rows.map(r => `• ${r.name}: ${r.from ? "a partir de " : ""}${kz(r.price)}${r.promo ? ` (-${r.promo}%)` : ""}`).join("\n") + "\n" + (o.origin || "") : "") + "\n\nCancelar a newsletter: " + link;
}
async function previewNewsletter(request, env, url) {
  const b = await readJson(request);
  const n = { subject: newsText(b.subject, 150, "O assunto", true).replace(/\n/g, " "), body: newsText(b.body, 20000, "O texto", true) };
  const rows = await newsProductRows(env, newsProducts(b.products));
  return json({ html: mailHtml(n, url.origin + "/api/newsletter/unsubscribe", { origin: url.origin, products: rows, name: "Maria Silva" }) });
}
async function testNewsletter(request, env, url) {
  if (!env.RESEND_API_KEY || !env.NEWSLETTER_FROM) throw bad("O envio automático ainda não está ligado.");
  needSecret(env);
  const b = await readJson(request), to = emailOf(b.email);
  const n = { subject: newsText(b.subject, 150, "O assunto", true).replace(/\n/g, " "), body: newsText(b.body, 20000, "O texto", true) };
  const rows = await newsProductRows(env, newsProducts(b.products));
  const link = `${url.origin}/api/newsletter/unsubscribe?e=${encodeURIComponent(to)}&t=${await unsubToken(env, to)}`;
  let r; try { r = await mailSend(env, { from: env.NEWSLETTER_FROM, to: [to], subject: "[TESTE] " + personal(n.subject, "Maria"), html: mailHtml(n, link, { origin: url.origin, products: rows, name: "Maria" }), text: mailText(n, link, rows, { origin: url.origin, name: "Maria" }) }, 15000); } catch { throw new HttpError(502, "Não foi possível falar com o serviço de email. Tente outra vez."); }
  if (!r.ok) throw mailFail(r);
  return json({ ok: true });
}
const AUDIENCES = {
  todos: "",
  contas: " AND email IN (SELECT email FROM customers)",
  compradores: " AND (email IN (SELECT c.email FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id AND o.status != 'cancelado')) OR email IN (SELECT lower(email) FROM orders WHERE email != '' AND status != 'cancelado'))"
};
async function sendNewsletter(request, env, id, url) {
  if (!env.RESEND_API_KEY || !env.NEWSLETTER_FROM) throw bad("O envio automático ainda não está ligado. Use «Abrir no email» ou «Copiar emails».");
  needSecret(env);
  const b = await readJson(request).catch(() => ({}));
  const n = await env.DB.prepare("SELECT * FROM newsletters WHERE id = ?").bind(id).first();
  if (!n) throw new HttpError(404, "Newsletter não encontrada");
  if (n.status === "enviada" && !b.again) throw new HttpError(409, "Esta newsletter já foi enviada.");
  const aud = b.audience == null ? "todos" : String(b.audience);
  if (!(aud in AUDIENCES)) throw bad("Destinatários inválidos");
  const subs = (await env.DB.prepare("SELECT email, name FROM subscribers WHERE active = 1" + AUDIENCES[aud] + " ORDER BY id").all()).results;
  if (!subs.length) throw bad("Não há subscritores com o visto marcado nesta lista.");
  const rows = await newsProductRows(env, newsProducts(parseJson(n.products, [])));
  let sent = 0, check = null;
  for (let i = 0; i < subs.length; i += 100) {
    const batch = await Promise.all(subs.slice(i, i + 100).map(async s => {
      const link = `${url.origin}/api/newsletter/unsubscribe?e=${encodeURIComponent(s.email)}&t=${await unsubToken(env, s.email)}`, o = { origin: url.origin, products: rows, name: s.name };
      return { from: env.NEWSLETTER_FROM, to: [s.email], subject: personal(n.subject, s.name), html: mailHtml(n, link, o), text: mailText(n, link, rows, o), headers: { "List-Unsubscribe": `<${link}>` } };
    }));
    let r; try { r = await mailBatch(env, batch); } catch { r = { ok: false, status: 0, message: "sem ligação ao serviço de email" }; }
    if (!r.ok) {
      await env.DB.prepare("UPDATE newsletters SET sent_count = ? WHERE id = ?").bind(sent, id).run();
      throw new HttpError(502, `O serviço de email recusou o envio (${r.status || "erro"})${r.message ? ": " + r.message : ""}. Enviados antes do erro: ${sent}.`);
    }
    if (!check) check = { id: r.id, email: batch[0].to[0] };
    sent += batch.length;
  }
  await env.DB.prepare("UPDATE newsletters SET status = 'enviada', sent_at = datetime('now'), sent_count = ? WHERE id = ?").bind(sent, id).run();
  return json({ ok: true, sent, check });
}

/* ---------- equipa: ponto (entrada/saída), horas e recibos ---------- */
const WAT_MS = 3600_000; // Angola = UTC+1 o ano todo
const isoNow = () => new Date().toISOString().slice(0, 19) + "Z";
const watMonth = iso => new Date(Date.parse(iso) + WAT_MS).toISOString().slice(0, 7);
const watDay = iso => new Date(Date.parse(iso) + WAT_MS).toISOString().slice(0, 10);
const shiftMin = (a, b) => b ? Math.max(0, Math.round((Date.parse(b) - Date.parse(a)) / 60000)) : 0;
let staffSaltCache = null;
async function staffSalt(env) {
  if (staffSaltCache) return staffSaltCache;
  let r = await env.DB.prepare("SELECT v FROM settings WHERE k = 'staff_salt'").first();
  if (!r) { await env.DB.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('staff_salt', ?)").bind(randomId(32)).run(); r = await env.DB.prepare("SELECT v FROM settings WHERE k = 'staff_salt'").first(); }
  return (staffSaltCache = r.v);
}
const staffHash = async (env, code) => hex(await hmac(await staffSalt(env), "ponto:" + code)).slice(0, 40);
async function newStaffCode(env) {
  for (let i = 0; i < 30; i++) {
    const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 900000 + 100000), h = await staffHash(env, code);
    if (!(await env.DB.prepare("SELECT 1 FROM staff WHERE code_h = ?").bind(h).first())) return { code, h };
  }
  throw new HttpError(500, "Não foi possível gerar um código. Tente de novo.");
}
function staffFields(b) {
  const inss = Number(b.inss == null || b.inss === "" ? 0 : b.inss);
  if (!Number.isFinite(inss) || inss < 0 || inss > 30) throw bad("O desconto INSS tem de estar entre 0 e 30 %");
  const pay_mode = b.pay_mode === "hora" ? "hora" : "dia";
  return { name: str(b.name, 80, "O nome", true), role: str(b.role, 60, "A função"), phone: str(b.phone, 30, "O telefone"), rate: int(b.rate == null || b.rate === "" ? 0 : b.rate, 0, 100000000, "O valor"), pay_mode, inss: Math.round(inss * 100) / 100 };
}
async function adminCreateStaff(request, env) {
  const f = staffFields(await readJson(request)), { code, h } = await newStaffCode(env);
  const r = await env.DB.prepare("INSERT INTO staff (name, role, phone, rate, pay_mode, inss, code_h) VALUES (?,?,?,?,?,?,?)").bind(f.name, f.role, f.phone, f.rate, f.pay_mode, f.inss, h).run();
  return json({ id: r.meta.last_row_id, code });
}
async function adminPatchStaff(request, env, id) {
  const b = await readJson(request), f = staffFields(b), active = b.active === false || b.active === 0 ? 0 : 1;
  const r = await env.DB.prepare("UPDATE staff SET name=?, role=?, phone=?, rate=?, pay_mode=?, inss=?, active=? WHERE id=?").bind(f.name, f.role, f.phone, f.rate, f.pay_mode, f.inss, active, id).run();
  if (!r.meta.changes) throw new HttpError(404, "Funcionário não encontrado");
  return json({ ok: true });
}
async function adminStaffCode(env, id) {
  if (!(await env.DB.prepare("SELECT 1 FROM staff WHERE id = ?").bind(id).first())) throw new HttpError(404, "Funcionário não encontrado");
  const { code, h } = await newStaffCode(env);
  await env.DB.prepare("UPDATE staff SET code_h = ? WHERE id = ?").bind(h, id).run();
  return json({ code });
}
async function adminDeleteStaff(env, id) {
  await env.DB.batch([env.DB.prepare("DELETE FROM shifts WHERE staff_id = ?").bind(id), env.DB.prepare("DELETE FROM payadj WHERE staff_id = ?").bind(id), env.DB.prepare("DELETE FROM staff WHERE id = ?").bind(id)]);
  return json({ ok: true });
}
// instante vindo do painel: «2026-12-29T08:00:00Z» (o painel converte a hora de Angola para UTC)
function stamp(v, label) {
  const s = String(v || "").trim();
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?(\.\d+)?Z$/.test(s) || isNaN(Date.parse(s))) throw bad(`${label} inválida`);
  const t = Date.parse(s); if (t > Date.now() + 86400_000 || t < Date.now() - 800 * 86400_000) throw bad(`${label} fora do intervalo permitido`);
  return new Date(t).toISOString().slice(0, 19) + "Z";
}
function shiftFields(b) {
  const start = stamp(b.start, "A hora de entrada"), end = b.end ? stamp(b.end, "A hora de saída") : null;
  if (end && Date.parse(end) <= Date.parse(start)) throw bad("A saída tem de ser depois da entrada");
  if (end && Date.parse(end) - Date.parse(start) > 24 * 3600_000) throw bad("Um turno não pode ter mais de 24 horas");
  return { start, end, note: str(b.note, 200, "A nota") };
}
async function adminAddShift(request, env) {
  const b = await readJson(request), sid = int(b.staff_id, 1, 1e12, "Funcionário"), f = shiftFields(b);
  if (!(await env.DB.prepare("SELECT 1 FROM staff WHERE id = ?").bind(sid).first())) throw new HttpError(404, "Funcionário não encontrado");
  if (!f.end && (await env.DB.prepare("SELECT 1 FROM shifts WHERE staff_id = ? AND end_at IS NULL").bind(sid).first())) throw new HttpError(409, "Este funcionário já tem uma entrada em aberto.");
  const r = await env.DB.prepare("INSERT INTO shifts (staff_id, start_at, end_at, note, src) VALUES (?,?,?,?, 'painel')").bind(sid, f.start, f.end, f.note).run();
  return json({ id: r.meta.last_row_id });
}
async function adminPatchShift(request, env, id) {
  const f = shiftFields(await readJson(request));
  const r = await env.DB.prepare("UPDATE shifts SET start_at=?, end_at=?, note=? WHERE id=?").bind(f.start, f.end, f.note, id).run();
  if (!r.meta.changes) throw new HttpError(404, "Turno não encontrado");
  return json({ ok: true });
}
async function adminPayadj(request, env) {
  const b = await readJson(request), sid = int(b.staff_id, 1, 1e12, "Funcionário");
  const month = String(b.month || ""); if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw bad("Mês inválido");
  const food = int(b.food == null || b.food === "" ? 0 : b.food, 0, 1e9, "O subsídio de alimentação"), transport = int(b.transport == null || b.transport === "" ? 0 : b.transport, 0, 1e9, "O subsídio de transporte");
  const bonus = int(b.bonus == null || b.bonus === "" ? 0 : b.bonus, 0, 1e9, "O bónus"), deduction = int(b.deduction == null || b.deduction === "" ? 0 : b.deduction, 0, 1e9, "O desconto");
  await env.DB.prepare("INSERT INTO payadj (staff_id, month, bonus, food, transport, deduction, note) VALUES (?,?,?,?,?,?,?) ON CONFLICT(staff_id, month) DO UPDATE SET bonus = excluded.bonus, food = excluded.food, transport = excluded.transport, deduction = excluded.deduction, note = excluded.note").bind(sid, month, bonus, food, transport, deduction, str(b.note, 200, "A nota")).run();
  return json({ ok: true });
}
// entrar/sair em nome do funcionário (chefia)
async function adminClock(request, env, id) {
  const b = await readJson(request).catch(() => ({}));
  const st = await env.DB.prepare("SELECT id FROM staff WHERE id = ?").bind(id).first(); if (!st) throw new HttpError(404, "Funcionário não encontrado");
  return json(await clockToggle(env, id, b.action === "out" ? "out" : "in", "painel"));
}
async function clockToggle(env, sid, action, src) {
  const open = await env.DB.prepare("SELECT id, start_at FROM shifts WHERE staff_id = ? AND end_at IS NULL ORDER BY id DESC LIMIT 1").bind(sid).first();
  const now = isoNow();
  if (action === "in") {
    if (open) throw new HttpError(409, "Já registou a entrada. Falta registar a saída.");
    await env.DB.prepare("INSERT INTO shifts (staff_id, start_at, src) VALUES (?, ?, ?)").bind(sid, now, src).run();
    return { ok: true, action: "in", at: now };
  }
  if (!open) throw new HttpError(409, "Não há nenhuma entrada em aberto para fechar.");
  let end = now; if (Date.parse(now) - Date.parse(open.start_at) > 24 * 3600_000) end = new Date(Date.parse(open.start_at) + 24 * 3600_000).toISOString().slice(0, 19) + "Z"; // esqueceu-se de sair: máx. 24 h, a chefia corrige
  await env.DB.prepare("UPDATE shifts SET end_at = ? WHERE id = ?").bind(end, open.id).run();
  return { ok: true, action: "out", at: end, minutes: shiftMin(open.start_at, end) };
}
// página do funcionário (/ponto): entra com o código de 6 dígitos
async function pontoStaff(request, env) {
  const ip = "p:" + clientIp(request);
  await throttleCheck(env, ip, 12);
  const b = await readJson(request), code = String(b.code || "").replace(/\D/g, "");
  if (code.length !== 6) { await throttleHit(env, ip); throw bad("O código tem 6 números."); }
  const st = await env.DB.prepare("SELECT id, name, role FROM staff WHERE code_h = ? AND active = 1").bind(await staffHash(env, code)).first();
  if (!st) { await throttleHit(env, ip); throw new HttpError(401, "Código errado. Fale com a chefia."); }
  await env.DB.prepare("DELETE FROM attempts WHERE ip = ?").bind(ip).run();
  return { b, st };
}
async function pontoSummary(env, st) {
  const month = watMonth(isoNow());
  const rows = (await env.DB.prepare("SELECT id, start_at, end_at FROM shifts WHERE staff_id = ? AND start_at >= ? ORDER BY start_at DESC").bind(st.id, new Date(Date.now() - 40 * 86400_000).toISOString()).all()).results;
  const open = rows.find(x => !x.end_at) || null, today = watDay(isoNow());
  let m = 0, d = 0; for (const x of rows) { if (!x.end_at) continue; const mins = shiftMin(x.start_at, x.end_at); if (watMonth(x.start_at) === month) m += mins; if (watDay(x.start_at) === today) d += mins; }
  return { name: st.name, role: st.role, open: open ? open.start_at : null, today_min: d, month_min: m, now: isoNow(), recent: rows.filter(x => x.end_at).slice(0, 8).map(x => ({ start: x.start_at, end: x.end_at, min: shiftMin(x.start_at, x.end_at) })) };
}
async function pontoStatus(request, env) { const { st } = await pontoStaff(request, env); return json(await pontoSummary(env, st)); }
async function pontoClock(request, env) {
  const { b, st } = await pontoStaff(request, env);
  if (b.action !== "in" && b.action !== "out") throw bad("Ação inválida");
  const r = await clockToggle(env, st.id, b.action, "ponto");
  return json({ ...r, ...(await pontoSummary(env, st)) });
}

/* ---------- avisos de novas encomendas ---------- */
// ---------- Envio de email: Resend (chave re_…) ou Brevo (chave xkeysib-…) — detectado pela chave ----------
const isBrevo = env => /^xkeysib-/.test(String(env.RESEND_API_KEY || ""));
const parseFrom = f => { const m = /^(.*?)\s*<([^<>]+)>\s*$/.exec(String(f || "")); return m ? (m[1].trim() ? { name: m[1].trim().replace(/^"|"$/g, ""), email: m[2].trim() } : { email: m[2].trim() }) : { email: String(f || "").trim() }; };
async function mailReply(r) {
  let message = "", id = "";
  try {
    const j = await r.json();
    if (r.ok) id = String(j.id || j.messageId || (j.messageIds && j.messageIds[0]) || (j.data && j.data[0] && j.data[0].id) || "").slice(0, 200);
    else message = String(j.message || "");
  } catch { /* sem corpo */ }
  return { ok: r.ok, status: r.status, id, message: message.replace(/[<>]/g, "").slice(0, 220) };
}
// Pergunta ao Brevo/Resend o que aconteceu a um email (entregue, bloqueado, devolvido…)
async function mailStatus(request, env) {
  if (!env.RESEND_API_KEY) throw bad("O envio automático não está ligado.");
  const b = await readJson(request), email = emailOf(b.email), id = String(b.id || "");
  if (id && !/^[A-Za-z0-9_<>@.\-]{6,200}$/.test(id)) throw bad("Identificador inválido");
  const nome = isBrevo(env) ? "Brevo" : "Resend";
  let r;
  try {
    if (isBrevo(env)) r = await fetch("https://api.brevo.com/v3/smtp/statistics/events?" + new URLSearchParams({ email, days: "2", limit: "30", sort: "desc" }), { signal: AbortSignal.timeout(10000), headers: { "api-key": env.RESEND_API_KEY, accept: "application/json" } });
    else { if (!id) throw bad("Falta o identificador do email."); r = await fetch("https://api.resend.com/emails/" + encodeURIComponent(id), { signal: AbortSignal.timeout(10000), headers: { authorization: "Bearer " + env.RESEND_API_KEY } }); }
  } catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(502, `Não foi possível falar com o ${nome}. Tente outra vez.`); }
  if (!r.ok) { const m = await mailReply(r); throw new HttpError(502, `O ${nome} recusou a consulta (${r.status})${m.message ? ": " + m.message : "."}`); }
  const j = await r.json().catch(() => ({})), clean = (v, n) => String(v || "").replace(/[<>]/g, "").slice(0, n);
  if (isBrevo(env)) {
    let ev = Array.isArray(j.events) ? j.events : [];
    if (id) { const mine = ev.filter(e => String(e.messageId || "") === id); if (mine.length) ev = mine; }
    return json({ provider: "brevo", events: ev.slice(0, 12).map(e => ({ event: clean(e.event, 30), reason: clean(e.reason, 200), date: clean(e.date, 40) })) });
  }
  return json({ provider: "resend", events: j.last_event ? [{ event: clean(j.last_event, 30), reason: "", date: clean(j.created_at, 40) }] : [] });
}
// m = { from, to:[emails], reply_to?, subject, text?, html?, headers? }
async function mailSend(env, m, ms = 10000) {
  if (isBrevo(env)) {
    const body = { sender: parseFrom(m.from), to: m.to.map(email => ({ email })), subject: m.subject };
    if (m.html) body.htmlContent = m.html; if (m.text) body.textContent = m.text;
    if (m.reply_to) body.replyTo = { email: m.reply_to };
    return mailReply(await fetch("https://api.brevo.com/v3/smtp/email", { method: "POST", signal: AbortSignal.timeout(ms), headers: { "api-key": env.RESEND_API_KEY, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(body) }));
  }
  return mailReply(await fetch("https://api.resend.com/emails", { method: "POST", signal: AbortSignal.timeout(ms), headers: { authorization: "Bearer " + env.RESEND_API_KEY, "content-type": "application/json" }, body: JSON.stringify(m) }));
}
async function mailBatch(env, list) {
  if (isBrevo(env)) {
    const body = { sender: parseFrom(list[0].from), subject: list[0].subject, htmlContent: list[0].html, messageVersions: list.map(m => ({ to: m.to.map(email => ({ email })), subject: m.subject, htmlContent: m.html })) };
    return mailReply(await fetch("https://api.brevo.com/v3/smtp/email", { method: "POST", signal: AbortSignal.timeout(25000), headers: { "api-key": env.RESEND_API_KEY, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(body) }));
  }
  return mailReply(await fetch("https://api.resend.com/emails/batch", { method: "POST", signal: AbortSignal.timeout(25000), headers: { authorization: "Bearer " + env.RESEND_API_KEY, "content-type": "application/json" }, body: JSON.stringify(list) }));
}
const mailFail = r => new HttpError(502, `O serviço de email recusou o envio (${r.status})${r.message ? ": " + r.message : "."}`);
// ---------- Email ligado pelo painel (alternativa aos segredos do Cloudflare) ----------
// Os segredos do Cloudflare têm prioridade. A chave escrita no painel fica na base de dados e nunca volta para o ecrã (só os últimos 4 caracteres).
let mailCache = null;
async function mailCfg(env) {
  if (mailCache && Date.now() - mailCache.at < 15000) return mailCache.cfg;
  const cfg = {};
  try { const r = await env.DB.prepare("SELECT k, v FROM settings WHERE k IN ('resend_key','mail_from','order_email')").all(); for (const x of r.results) cfg[x.k] = x.v; } catch { /* tabela ainda não existe */ }
  mailCache = { at: Date.now(), cfg }; return cfg;
}
async function withMail(env) {
  if (env.RESEND_API_KEY && env.NEWSLETTER_FROM && env.ORDER_EMAIL) return env;
  const c = await mailCfg(env);
  return { ...env, RESEND_API_KEY: env.RESEND_API_KEY || c.resend_key || "", NEWSLETTER_FROM: env.NEWSLETTER_FROM || c.mail_from || "", ORDER_EMAIL: env.ORDER_EMAIL || c.order_email || "", MAIL_SRC: env.RESEND_API_KEY ? "cloudflare" : "painel" };
}
const mailInfo = env => ({ auto: !!(env.RESEND_API_KEY && env.NEWSLETTER_FROM), source: env.MAIL_SRC || (env.RESEND_API_KEY ? "cloudflare" : "painel"), from: env.NEWSLETTER_FROM || "", order_email: env.ORDER_EMAIL || "", key_hint: env.RESEND_API_KEY ? (isBrevo(env) ? "xkeysib-••••" : "re_••••") + String(env.RESEND_API_KEY).slice(-4) : "", provider: !env.RESEND_API_KEY ? "" : isBrevo(env) ? "brevo" : "resend" });
async function saveMailSettings(request, env) {
  const b = await readJson(request), put = async (k, v) => {
    if (v) await env.DB.prepare("INSERT INTO settings (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind(k, v).run();
    else await env.DB.prepare("DELETE FROM settings WHERE k = ?1").bind(k).run();
  };
  if (b.clear === true) { await env.DB.prepare("DELETE FROM settings WHERE k IN ('resend_key','mail_from','order_email')").run(); mailCache = null; return json({ ok: true }); }
  if (typeof b.key === "string" && b.key.trim()) {
    const key = b.key.trim();
    if (!/^(re_[A-Za-z0-9_\-]{8,200}|xkeysib-[A-Za-z0-9_\-]{20,250})$/.test(key)) throw bad("Esta chave não parece válida. A do Brevo começa por «xkeysib-» e a do Resend por «re_». Copie-a inteira.");
    await put("resend_key", key);
  }
  if (b.from !== undefined) {
    const f = String(b.from || "").trim();
    if (f && (f.length > 150 || !(/^[^<>"\r\n]{1,60} <[^\s<>@]+@[^\s<>@]+\.[^\s<>@]{2,}>$/.test(f) || /^[^\s<>@"]+@[^\s<>@"]+\.[^\s<>@"]{2,}$/.test(f)))) throw bad("Remetente inválido. Use por exemplo: Movisom Angola <loja@seudominio.com>");
    await put("mail_from", f);
  }
  if (b.order_email !== undefined) {
    const list = String(b.order_email || "").split(/[,;\s]+/).map(x => x.trim()).filter(Boolean);
    if (list.length > 5) throw bad("No máximo 5 emails.");
    for (const e of list) emailOf(e);
    await put("order_email", list.map(x => x.toLowerCase()).join(","));
  }
  mailCache = null; return json({ ok: true });
}
async function testMailSettings(request, env) {
  if (!(env.RESEND_API_KEY && env.NEWSLETTER_FROM)) throw bad("Falta a chave ou o remetente. Guarde primeiro.");
  const to = emailOf((await readJson(request)).email);
  let r; try {
    r = await mailSend(env, { from: env.NEWSLETTER_FROM, to: [to], subject: "Teste da Movisom Angola ✓", text: "Se está a ler isto, o envio automático de email da Movisom Angola está a funcionar.\n\nJá pode enviar newsletters a partir do painel." });
  } catch { throw new HttpError(502, "Não foi possível falar com o serviço de email. Tente outra vez."); }
  if (!r.ok) throw new HttpError(502, `O ${isBrevo(env) ? "Brevo" : "Resend"} recusou o envio (${r.status})${r.message ? ": " + r.message : "."}`);
  return json({ ok: true, id: r.id, email: to });
}
// Telegram: segredos TELEGRAM_TOKEN + TELEGRAM_CHAT · Email: RESEND_API_KEY + NEWSLETTER_FROM + ORDER_EMAIL
const notifyWays = env => ({ telegram: !!(env.TELEGRAM_TOKEN && env.TELEGRAM_CHAT), email: !!(env.RESEND_API_KEY && env.NEWSLETTER_FROM && env.ORDER_EMAIL) });
const kz = n => String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g, " ") + " Kz";
async function sendNotice(env, subject, text) {
  const ways = notifyWays(env), out = { telegram: null, email: null };
  const jobs = [];
  if (ways.telegram) jobs.push(fetch(`https://api.telegram.org/bot${env.TELEGRAM_TOKEN}/sendMessage`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT, text: subject + "\n" + text, disable_web_page_preview: true }) })
    .then(r => { out.telegram = r.ok; }, () => { out.telegram = false; }));
  if (ways.email) jobs.push(mailSend(env, { from: env.NEWSLETTER_FROM, to: String(env.ORDER_EMAIL).split(",").map(x => x.trim()).filter(Boolean).slice(0, 5), subject, text })
    .then(r => { out.email = r.ok; }, () => { out.email = false; }));
  await Promise.all(jobs);
  return out;
}
function notifyOrder(env, o, origin) {
  const text = [
    `${o.name} · ${o.phone}`, "",
    ...o.items.map(i => `${i.qty} x ${i.name}${i.opt ? " (" + i.opt + ")" : ""}: ${kz(i.price * i.qty)}`), "",
    ...(o.ship ? [`Envio: ${kz(o.ship)}`] : []), `Total: ${kz(o.total)}`, `Pagamento: ${o.method}`, `Entrega: ${o.delivery}${o.address ? " · " + o.address : ""}`,
    o.notes ? `Observações: ${o.notes}` : "", "", `Painel: ${origin}/admin`,
  ].filter((l, i, a) => l !== "" || (i > 0 && a[i - 1] !== "")).join("\n");
  return sendNotice(env, `Nova encomenda ${o.ref} · ${kz(o.total)}`, text);
}
// avisos de outros acontecimentos (cliente novo, subscrição, avaliação, stock baixo): Telegram e/ou email, sem atrasar a resposta
function notifyEvent(env, ctx, subject, text) {
  const ways = notifyWays(env); if (!ways.telegram && !ways.email) return;
  const job = sendNotice(env, subject, text).catch(e => console.error("notify", e));
  if (ctx && ctx.waitUntil) ctx.waitUntil(job);
}
async function notifyTest(env, url) {
  const ways = notifyWays(env);
  if (!ways.telegram && !ways.email) throw bad("Os avisos fora do painel ainda não estão ligados no Cloudflare.");
  return json({ ok: true, ...(await sendNotice(env, "Movisom: aviso de teste", "Os avisos de novas encomendas estão a funcionar.\nPainel: " + url.origin + "/admin")) });
}
// o painel pergunta de 30 em 30 segundos se há novidades; com ?r=&c=&s=&k= (o que já conhece) devolve também o que é novo
async function pulse(env, url) {
  const q = new URL(url).searchParams, has = k => q.has(k) && /^\d+$/.test(q.get(k)), num = k => Number(q.get(k));
  const [a, l, r, nr, nc, ns, nk, lo] = await env.DB.batch([
    env.DB.prepare("SELECT COUNT(*) AS n FROM orders WHERE status = 'pendente'"),
    env.DB.prepare("SELECT id, name, total, created_at FROM orders WHERE source = 'online' ORDER BY created_at DESC, id DESC LIMIT 1"),
    env.DB.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM reviews"),
    env.DB.prepare("SELECT r.id, r.name, r.stars, (SELECT name FROM products p WHERE p.id = r.product_id) AS product FROM reviews r WHERE r.id > ? ORDER BY r.id LIMIT 5").bind(has("r") ? num("r") : 1e15),
    env.DB.prepare("SELECT id, name FROM customers WHERE id > ? ORDER BY id LIMIT 5").bind(has("c") ? num("c") : 1e15),
    env.DB.prepare("SELECT id, email FROM subscribers WHERE id > ? ORDER BY id LIMIT 5").bind(has("s") ? num("s") : 1e15),
    env.DB.prepare("SELECT id, name, email, total FROM carts WHERE id > ? ORDER BY id LIMIT 5").bind(has("k") ? num("k") : 1e15),
    env.DB.prepare("SELECT id, name, stock FROM products WHERE active = 1 AND stock IS NOT NULL AND stock <= ? ORDER BY stock, id LIMIT 30").bind(LOW_STOCK),
  ]);
  let visitors = null;
  try {
    const now = Date.now();
    const [t, o] = await env.DB.batch([env.DB.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(views),0) AS w FROM visits WHERE day = ?").bind(dayOf(now)), env.DB.prepare("SELECT COUNT(*) AS n FROM visits WHERE last_at > ?").bind(now - 15 * 60_000)]);
    visitors = { today: t.results[0].n, views: t.results[0].w, online: o.results[0].n };
  } catch {}
  return json({
    pending: a.results[0].n, last: l.results[0] || null, review: r.results[0].m,
    reviews: nr.results, customers: nc.results, subscribers: ns.results, carts: nk.results, low: lo.results, visitors,
  });
}


/* ---------- contagem de visitas (sem cookies, sem guardar IP) ---------- */
// Cada visitante é só um código que muda todos os dias (resumo irreversível de IP + navegador + dia). Serve para contar pessoas diferentes, nunca para as identificar.
const BOT = /bot|crawl|spider|slurp|preview|facebookexternalhit|headless|lighthouse|monitor|curl|wget|python|axios|node-fetch|go-http|java\//i;
const dayOf = ms => new Date(ms + 3600_000).toISOString().slice(0, 10); // dia em Angola (UTC+1)
const noContent = () => new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
async function recordHit(request, env) {
  try {
    const ua = request.headers.get("user-agent") || "";
    if (!ua || BOT.test(ua)) return noContent();
    const b = await request.json().catch(() => ({}));
    const now = Date.now(), day = dayOf(now);
    const h = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(`${secretOf(env) || "movisom"}|${day}|${clientIp(request)}|${ua}`)))).slice(0, 20);
    const device = /iPad|Tablet/i.test(ua) ? "tablet" : /Mobi|Android|iPhone/i.test(ua) ? "mobile" : "desktop";
    let ref = String(b && b.ref || "").toLowerCase().replace(/^www\./, "").slice(0, 60); if (!/^[a-z0-9._-]{1,60}$/.test(ref)) ref = "";
    const pid = b && Number.isInteger(b.p) && b.p > 0 && b.p < 1e9 ? b.p : 0;
    if (pid) {
      if (await env.DB.prepare("SELECT 1 FROM products WHERE id = ?").bind(pid).first())
        await env.DB.batch([
          env.DB.prepare("UPDATE visits SET last_at = ? WHERE day = ? AND h = ?").bind(now, day, h),
          env.DB.prepare("INSERT INTO visit_products (day, product_id, views) VALUES (?,?,1) ON CONFLICT(day, product_id) DO UPDATE SET views = views + 1").bind(day, pid),
        ]);
    } else {
      await env.DB.prepare("INSERT INTO visits (day, h, views, last_at, device, ref) VALUES (?,?,1,?,?,?) ON CONFLICT(day, h) DO UPDATE SET views = MIN(views + 1, 300), last_at = excluded.last_at").bind(day, h, now, device, ref).run();
      if (Math.random() < 0.02) { // limpeza: guarda 400 dias
        const old = dayOf(now - 400 * 86400_000);
        await env.DB.batch([env.DB.prepare("DELETE FROM visits WHERE day < ?").bind(old), env.DB.prepare("DELETE FROM visit_products WHERE day < ?").bind(old)]);
      }
    }
  } catch (e) { console.error("hit", e); }
  return noContent();
}
async function adminStats(env, url) {
  const n = Number(url.searchParams.get("days")), days = [7, 30, 90].includes(n) ? n : 30;
  const now = Date.now(), from = dayOf(now - (days - 1) * 86400_000), today = dayOf(now);
  const [d, dev, refs, prods, onl, ord] = await env.DB.batch([
    env.DB.prepare("SELECT day, COUNT(*) AS v, SUM(views) AS w FROM visits WHERE day >= ? GROUP BY day").bind(from),
    env.DB.prepare("SELECT device, COUNT(*) AS n FROM visits WHERE day >= ? GROUP BY device").bind(from),
    env.DB.prepare("SELECT ref, COUNT(*) AS n FROM visits WHERE day >= ? GROUP BY ref ORDER BY n DESC LIMIT 8").bind(from),
    env.DB.prepare("SELECT vp.product_id AS id, p.name AS name, SUM(vp.views) AS n FROM visit_products vp LEFT JOIN products p ON p.id = vp.product_id WHERE vp.day >= ? GROUP BY vp.product_id ORDER BY n DESC LIMIT 10").bind(from),
    env.DB.prepare("SELECT COUNT(*) AS n FROM visits WHERE last_at > ?").bind(now - 15 * 60_000),
    env.DB.prepare("SELECT COUNT(*) AS n FROM orders WHERE source = 'online' AND created_at >= ?").bind(from + " 00:00:00"),
  ]);
  const by = new Map(d.results.map(r => [r.day, r])), daily = [];
  for (let i = days - 1; i >= 0; i--) { const day = dayOf(now - i * 86400_000), r = by.get(day); daily.push({ day, visitors: r ? r.v : 0, views: r ? r.w : 0 }); }
  return json({
    days, today, daily, online: onl.results[0].n, orders: ord.results[0].n,
    devices: dev.results.map(r => ({ device: r.device || "?", n: r.n })),
    refs: refs.results.map(r => ({ ref: r.ref, n: r.n })),
    products: prods.results.map(r => ({ id: r.id, name: r.name || "(produto apagado)", n: r.n })),
  });
}

/* ---------- campanha da loja (rótulo dos produtos com desconto) ---------- */
async function getCampaign(env) {
  const c = await env.DB.prepare("SELECT label, heading, color, active FROM shop_campaign WHERE id = 1").first();
  return c ? { ...c, active: c.active ? 1 : 0 } : { ...DEFAULT_CAMPAIGN };
}
async function saveCampaign(request, env) {
  const b = await readJson(request);
  const label = str(b.label, 60, "Rótulo", true), heading = str(b.heading, 90, "Título da secção", true);
  if (!/^#[0-9a-fA-F]{6}$/.test(String(b.color || ""))) throw bad("Cor inválida");
  const active = b.active === true || b.active === 1 ? 1 : 0;
  await env.DB.prepare("INSERT INTO shop_campaign (id, label, heading, color, active) VALUES (1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET label = excluded.label, heading = excluded.heading, color = excluded.color, active = excluded.active, updated_at = datetime('now')")
    .bind(label, heading, String(b.color).toLowerCase(), active).run();
  dropCache(); // a loja mostra já a campanha nova
  return json({ ok: true });
}

/* ---------- carrinhos esquecidos: lembrete por email ---------- */
// O carrinho só é guardado quando o cliente deu o email (conta, ou o campo «lembrete» no carrinho).
// O email usa sempre nomes e stock da base de dados, nunca texto vindo do navegador.
async function saveCart(request, env, url) {
  needSecret(env);
  const ip = "c:" + clientIp(request);
  const b = await readJson(request);
  const cust = await currentCustomer(request, env, false).catch(() => null);
  await throttleCheck(env, ip, cust ? 80 : 25);   // convidados: menos, porque o email indicado recebe lembretes
  const email = cust ? cust.email : emailOf(b.email);
  await throttleHit(env, ip);
  const raw = Array.isArray(b.items) ? b.items.slice(0, 30) : [];
  if (!raw.length) { await env.DB.prepare("DELETE FROM carts WHERE email = ?").bind(email).run(); return json({ ok: true }); }
  if (await env.DB.prepare("SELECT 1 FROM cart_optout WHERE email = ?").bind(email).first()) return json({ ok: true, optout: true });
  const ids = [...new Set(raw.map(i => int(i.id, 1, 1e9, "Produto")))];
  const rows = await env.DB.prepare(`SELECT id, name, price, promo FROM products WHERE active = 1 AND id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all();
  const byId = new Map(rows.results.map(r => [r.id, r]));
  const merged = new Map();
  for (const i of raw) {
    const p = byId.get(Number(i.id)); if (!p) continue;
    const q = Math.min(99, Math.max(1, Math.floor(Number(i.qty)) || 1));
    merged.set(p.id, { id: p.id, name: p.name, qty: Math.min(99, (merged.get(p.id)?.qty || 0) + q), price: discounted(p.price, p.promo) });
  }
  const items = [...merged.values()];
  if (!items.length) { await env.DB.prepare("DELETE FROM carts WHERE email = ?").bind(email).run(); return json({ ok: true }); }
  const name = cust ? cust.name : str(b.name, 100, "Nome");
  await env.DB.prepare("INSERT INTO carts (email, name, items, total, origin) VALUES (?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE name END, items = excluded.items, total = excluded.total, origin = excluded.origin, updated_at = datetime('now')")
    .bind(email, name, JSON.stringify(items), totalOf(items), url.origin).run();
  return json({ ok: true });
}
const cartStopToken = (env, email) => unsubToken(env, "cart:" + email);
async function cartStop(request, env, url) {
  if (!secretOf(env)) return page("Lembretes", "<h1>Indisponível</h1><p>Tente mais tarde.</p>");
  let email, t;
  if (request.method === "POST") { try { const f = await request.formData(); email = String(f.get("e") || ""); t = String(f.get("t") || ""); } catch { email = ""; t = ""; } }
  else { email = url.searchParams.get("e") || ""; t = url.searchParams.get("t") || ""; }
  email = email.trim().toLowerCase();
  if (!email || !(await safeEqual(t, await cartStopToken(env, email)))) return page("Lembretes", "<h1>Ligação inválida</h1><p>Esta ligação não é válida. Responda ao email da Movisom e retiramos o seu endereço.</p>");
  if (request.method !== "POST") return page("Lembretes", `<h1>Parar os lembretes do carrinho?</h1><p>Deixa de receber lembretes da Movisom Angola em <b>${esc(email)}</b>.</p><form method="post" action="/api/cart/stop"><input type="hidden" name="e" value="${esc(email)}"><input type="hidden" name="t" value="${esc(t)}"><button style="font:inherit;padding:12px 18px;border:0;border-radius:10px;background:#0369a1;color:#fff">Sim, parar os lembretes</button></form>`);
  await env.DB.batch([
    env.DB.prepare("INSERT OR IGNORE INTO cart_optout (email) VALUES (?)").bind(email),
    env.DB.prepare("DELETE FROM carts WHERE email = ?").bind(email),
  ]);
  return page("Lembretes", "<h1>Feito ✓</h1><p>Não vai receber mais lembretes do carrinho da Movisom Angola.</p>");
}
async function sendCartReminder(env, c, origin) {
  const base = c.origin || origin;
  const saved = parseJson(c.items, []);
  const ids = saved.map(i => i.id);
  if (!ids.length) return "vazio";
  const rows = await env.DB.prepare(`SELECT id, name, price, promo, stock FROM products WHERE active = 1 AND id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all();
  const now = new Map(rows.results.map(r => [r.id, r]));
  const lines = [];
  for (const i of saved) {
    const p = now.get(i.id);
    if (!p || (p.stock != null && p.stock <= 0)) continue;           // já não está à venda ou esgotou
    const qty = p.stock != null ? Math.min(i.qty, p.stock) : i.qty;
    lines.push({ name: p.name, qty, price: discounted(p.price, p.promo), low: p.stock != null && p.stock <= 5 ? p.stock : null });
  }
  if (!lines.length) return "indisponivel";
  const total = lines.reduce((t, l) => t + l.price * l.qty, 0);
  const link = `${base}/api/cart/stop?e=${encodeURIComponent(c.email)}&t=${await cartStopToken(env, c.email)}`;
  const hello = c.name ? `Olá ${String(c.name).split(/\s+/)[0]},` : "Olá,";
  const lowTxt = l => l.low != null ? ` — só ${l.low === 1 ? "resta 1 unidade" : "restam " + l.low + " unidades"}` : "";
  const text = [hello, "", "Deixou estes produtos no carrinho da Movisom Angola:", "",
    ...lines.map(l => `• ${l.qty} × ${l.name}: ${kz(l.price * l.qty)}${lowTxt(l)}`), "", `Total: ${kz(total)} (IVA incluído)`, "",
    "Termine a compra enquanto há stock: os produtos no carrinho não ficam reservados e podem esgotar.", "", `Continuar a compra: ${base}/`, "",
    "Dúvidas? Responda a este email ou fale connosco no WhatsApp: +244 944 507 331.", "", "Movisom Angola · Benguela", "", "Não quer receber estes lembretes? " + link].join("\n");
  const li = lines.map(l => `<li style="margin:0 0 8px"><b>${l.qty} × ${esc(l.name)}</b> — ${esc(kz(l.price * l.qty))}${l.low != null ? ` <span style="color:#b42318;font-weight:700">${esc(lowTxt(l).replace("— ", ""))}</span>` : ""}</li>`).join("");
  const html = `<div style="font:16px/1.5 Arial,sans-serif;color:#0b2136;max-width:560px;margin:auto"><h2 style="color:#0369a1;margin:0 0 12px">Esqueceu-se de algo no carrinho?</h2><p style="margin:0 0 14px">${esc(hello)}</p><p style="margin:0 0 14px">Deixou estes produtos no carrinho da Movisom Angola:</p><ul style="padding-left:20px;margin:0 0 14px">${li}</ul><p style="margin:0 0 14px"><b>Total: ${esc(kz(total))}</b> (IVA incluído)</p><p style="margin:0 0 18px">Termine a compra enquanto há stock: os produtos no carrinho não ficam reservados e podem esgotar.</p><p style="margin:0 0 22px"><a href="${esc(base)}/" style="background:#0369a1;color:#fff;text-decoration:none;padding:12px 20px;border-radius:10px;display:inline-block;font-weight:700">Continuar a compra</a></p><p style="margin:0 0 14px">Dúvidas? Responda a este email ou fale connosco no WhatsApp: +244 944 507 331.</p><hr style="border:0;border-top:1px solid #dde4ea;margin:24px 0"><p style="font-size:12px;color:#5b6b7a">Movisom Angola · Benguela. <a href="${esc(link)}" style="color:#5b6b7a">Não quero receber estes lembretes</a></p></div>`;
  const replyTo = String(env.ORDER_EMAIL || "capimovisom@gmail.com").split(",")[0].trim();
  let r;
  try {
    r = await mailSend(env, { from: env.NEWSLETTER_FROM, to: [c.email], reply_to: replyTo, subject: "Os seus produtos ainda estão no carrinho · Movisom Angola", text, html, headers: { "List-Unsubscribe": `<${link}>` } }, 8000);
  } catch { return "rede"; }
  if (!r.ok) return "recusado:" + r.status;
  await env.DB.prepare("UPDATE carts SET reminded_at = datetime('now'), reminders = reminders + 1 WHERE id = ?").bind(c.id).run();
  return "ok";
}
const mailOn = env => !!(env.RESEND_API_KEY && env.NEWSLETTER_FROM);
// carrinhos parados há 2 horas a 3 dias, ainda sem lembrete (ou lembrete há mais de 7 dias e carrinho mexido depois)
async function runCartReminders(env, limit = 20) {
  if (!mailOn(env) || !secretOf(env)) return { sent: 0, failed: 0, off: true };
  await migrate(env);
  const rows = (await env.DB.prepare(`SELECT * FROM carts c WHERE updated_at < datetime('now','-2 hours') AND updated_at > datetime('now','-3 days')
    AND (reminded_at IS NULL OR (reminded_at < datetime('now','-7 days') AND updated_at > reminded_at))
    AND email NOT IN (SELECT email FROM cart_optout)
    AND NOT EXISTS (SELECT 1 FROM orders o WHERE lower(o.email) = c.email AND o.created_at > c.updated_at)
    ORDER BY updated_at LIMIT ?`).bind(limit).all()).results;
  let sent = 0, failed = 0, skipped = 0;
  for (const c of rows) {
    const r = await sendCartReminder(env, c, "");
    if (r === "ok") sent++;
    else if (r === "vazio" || r === "indisponivel") { skipped++; await env.DB.prepare("UPDATE carts SET reminded_at = datetime('now') WHERE id = ?").bind(c.id).run(); }
    else failed++;
  }
  return { sent, failed, skipped };
}
async function adminRemindCart(env, url, id) {
  if (!mailOn(env)) throw bad("O envio automático de email ainda não está ligado. Use «Abrir no meu email».");
  needSecret(env);
  const c = await env.DB.prepare("SELECT * FROM carts WHERE id = ?").bind(id).first();
  if (!c) throw new HttpError(404, "Carrinho não encontrado");
  if (await env.DB.prepare("SELECT 1 FROM cart_optout WHERE email = ?").bind(c.email).first()) throw bad("Este cliente pediu para não receber lembretes.");
  const r = await sendCartReminder(env, c, url.origin);
  if (r === "indisponivel") throw bad("Os produtos deste carrinho já não estão disponíveis (esgotados ou retirados).");
  if (r !== "ok") throw new HttpError(502, "Não foi possível enviar o email. Tente de novo.");
  return json({ ok: true, to: c.email });
}
async function adminRemindAll(env) {
  if (!mailOn(env)) throw bad("O envio automático de email ainda não está ligado.");
  needSecret(env);
  return json({ ok: true, ...(await runCartReminders(env)) });
}

/* ---------- avaliações ---------- */
const shortName = n => { const w = String(n || "").trim().split(/\s+/).filter(Boolean); return !w.length ? "Cliente" : w.length === 1 ? w[0] : `${w[0]} ${w[w.length - 1][0].toUpperCase()}.`; };
const freeText = (v, max, label) => {
  const s = v == null ? "" : String(v).replace(/\r\n?/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  if (s.length > max) throw bad(`${label} é demasiado longo`);
  return s;
};
async function listReviews(request, env, url) {
  const pid = int(url.searchParams.get("product"), 1, 1e9, "Produto");
  const me = await currentCustomer(request, env, false).catch(() => null);
  const rows = await env.DB.prepare("SELECT id, customer_id, name, stars, text, rec, verified, reply, created_at FROM reviews WHERE product_id = ? AND hidden = 0 ORDER BY created_at DESC, id DESC LIMIT 200").bind(pid).all();
  return json({ reviews: rows.results.map(r => ({ id: r.id, name: r.name, stars: r.stars, text: r.text, rec: !!r.rec, verified: !!r.verified, reply: r.reply, date: r.created_at, mine: !!(me && me.id === r.customer_id) })) });
}
async function saveReview(request, env, ctx) {
  const c = await currentCustomer(request, env); // só clientes com conta: uma avaliação por produto
  await throttleCheck(env, "v:" + c.id, 12);
  const b = await readJson(request);
  const pid = int(b.product, 1, 1e9, "Produto"), stars = int(b.stars, 1, 5, "Estrelas"), text = freeText(b.text, 500, "O texto");
  const p = await env.DB.prepare("SELECT id FROM products WHERE id = ? AND active = 1").bind(pid).first();
  if (!p) throw new HttpError(404, "Produto não encontrado");
  await throttleHit(env, "v:" + c.id);
  const bought = await env.DB.prepare("SELECT items FROM orders WHERE customer_id = ? AND status IN ('pago','entregue') ORDER BY created_at DESC LIMIT 200").bind(c.id).all();
  const verified = bought.results.some(o => parseJson(o.items, []).some(i => i.id === pid)) ? 1 : 0;
  // quem altera a avaliação mantém a resposta da loja; se a loja a escondeu, continua escondida
  await env.DB.prepare("INSERT INTO reviews (product_id, customer_id, name, stars, text, rec, verified, hidden) VALUES (?,?,?,?,?,?,?,1) ON CONFLICT(product_id, customer_id) DO UPDATE SET name = excluded.name, stars = excluded.stars, text = excluded.text, rec = excluded.rec, verified = excluded.verified, hidden = 1, created_at = datetime('now')")
    .bind(pid, c.id, shortName(c.name), stars, text, b.rec === true ? 1 : 0, verified).run();
  dropCache();
  notifyEvent(env, ctx, `Nova avaliação ${"★".repeat(stars)}${"☆".repeat(5 - stars)}`, `${shortName(c.name)} · «${(await env.DB.prepare("SELECT name FROM products WHERE id = ?").bind(pid).first() || {}).name || "produto"}»${text ? "\n" + text.slice(0, 300) : ""}\n\nAprove-a no painel (Avaliações).`);
  return json({ ok: true, verified: !!verified });
}
async function deleteMyReview(request, env, id) {
  const c = await currentCustomer(request, env);
  const r = await env.DB.prepare("DELETE FROM reviews WHERE id = ? AND customer_id = ?").bind(id, c.id).run();
  if (!r.meta.changes) throw new HttpError(404, "Avaliação não encontrada");
  dropCache();
  return json({ ok: true });
}
async function adminPatchReview(request, env, id) {
  const b = await readJson(request);
  const r = await env.DB.prepare("UPDATE reviews SET hidden = COALESCE(?, hidden), reply = COALESCE(?, reply) WHERE id = ?")
    .bind(b.hidden === undefined ? null : (b.hidden ? 1 : 0), b.reply === undefined ? null : freeText(b.reply, 500, "A resposta"), id).run();
  if (!r.meta.changes) throw new HttpError(404, "Avaliação não encontrada");
  dropCache();
  return json({ ok: true });
}

/* ---------- cabeçalhos de segurança ---------- */
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
function secure(res) {
  if (res.status === 101) return res;
  const out = new Response(res.body, res);
  const h = out.headers;
  h.set("x-content-type-options", "nosniff");
  h.set("x-frame-options", "DENY");
  h.set("referrer-policy", "strict-origin-when-cross-origin");
  h.set("strict-transport-security", "max-age=31536000; includeSubDomains");
  h.set("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
  if ((h.get("content-type") || "").includes("text/html")) h.set("content-security-policy", CSP);
  return out;
}

/* ---------- router ---------- */
async function handleApi(request, env, url, ctx) {
  const path = url.pathname, method = request.method;
  let m;
  if (method === "GET" && path === "/api/catalog") {
    let data; try { data = await catalog(env); } catch { data = { products: [], banners: [] }; }
    return json(data, 200, { "cache-control": "no-store" });
  }
  if (method === "GET" && (m = /^\/api\/img\/([a-f0-9]{12,32})$/.exec(path))) return serveImage(env, m[1]);
  if (method === "POST" && path === "/api/admin/login") return login(request, env);
  if (method === "POST" && path === "/api/admin/setup") { if (!(await isAuthed(request, env))) return fail(401, "Sessão inválida. Entre de novo."); return setup(request, env); }
  if (!/^\/api\/(orders|track|reviews|cart|hit|account\/|newsletter\/|ponto\/|admin\/)/.test(path)) return fail(404, "Não encontrado");
  await migrate(env).catch(e => console.error("migrate", e)); // põe lojas já criadas em dia (contas, rastreio)

  if (method === "POST" && path === "/api/ponto/status") return pontoStatus(request, env);
  if (method === "POST" && path === "/api/ponto/clock") return pontoClock(request, env);
  if (method === "POST" && path === "/api/hit") return recordHit(request, env);
  if (method === "POST" && path === "/api/orders") return customerOrder(request, env, url, ctx);
  if (method === "POST" && path === "/api/cart") return saveCart(request, env, url);
  if (path === "/api/cart/stop" && (method === "GET" || method === "POST")) return cartStop(request, env, url);
  if (path === "/api/reviews") {
    if (method === "GET") return listReviews(request, env, url);
    if (method === "POST") return saveReview(request, env, ctx);
  }
  if (method === "DELETE" && (m = /^\/api\/reviews\/(\d+)$/.exec(path))) return deleteMyReview(request, env, int(m[1], 1, 1e12, "ID"));
  if (method === "POST" && path === "/api/track") return trackOrder(request, env);
  if (method === "POST" && path === "/api/account/register") return register(request, env, ctx);
  if (method === "POST" && path === "/api/account/login") return customerLogin(request, env);
  if (method === "GET" && path === "/api/account/me") return json({ customer: pubCustomer(await currentCustomer(request, env)) });
  if (method === "PUT" && path === "/api/account/me") return updateMe(request, env);
  if (method === "POST" && path === "/api/account/password") return changePassword(request, env);
  if (method === "GET" && path === "/api/account/orders") return myOrders(request, env);
  if (method === "POST" && path === "/api/newsletter/subscribe") return subscribe(request, env, ctx);
  if (path === "/api/newsletter/unsubscribe" && (method === "GET" || method === "POST")) return unsubscribe(request, env, url);
  if (!path.startsWith("/api/admin/")) return fail(404, "Não encontrado");
  if (!(await isAuthed(request, env))) return fail(401, "Sessão inválida. Entre de novo.");

  const id = s => int(s, 1, 1e12, "ID");
  if (method === "GET" && path === "/api/admin/data") return adminData(env);
  if (method === "GET" && path === "/api/admin/pulse") return pulse(env, request.url);
  if (method === "GET" && path === "/api/admin/stats") return adminStats(env, url);
  if (method === "POST" && path === "/api/admin/notify-test") return notifyTest(env, url);
  if ((m = /^\/api\/admin\/reviews\/(\d+)$/.exec(path))) {
    if (method === "PATCH") return adminPatchReview(request, env, id(m[1]));
    if (method === "DELETE") { await env.DB.prepare("DELETE FROM reviews WHERE id = ?").bind(id(m[1])).run(); dropCache(); return json({ ok: true }); }
  }
  if ((m = /^\/api\/admin\/products\/(\d+)\/stock$/.exec(path)) && method === "PUT") return setStock(request, env, id(m[1]));
  if ((m = /^\/api\/admin\/customers\/(\d+)\/password$/.exec(path)) && method === "POST") return adminCustomerPassword(request, env, id(m[1]));
  if ((m = /^\/api\/admin\/customers\/(\d+)$/.exec(path)) && method === "DELETE") return adminDeleteCustomer(env, id(m[1]));
  if (path === "/api/admin/customers" && method === "POST") return adminCreateCustomer(request, env);
  if ((m = /^\/api\/admin\/customers\/(\d+)$/.exec(path)) && method === "PATCH") return adminPatchCustomer(request, env, id(m[1]));
  if (method === "POST" && path === "/api/admin/staff") return adminCreateStaff(request, env);
  if ((m = /^\/api\/admin\/staff\/(\d+)$/.exec(path))) {
    if (method === "PATCH") return adminPatchStaff(request, env, id(m[1]));
    if (method === "DELETE") return adminDeleteStaff(env, id(m[1]));
  }
  if ((m = /^\/api\/admin\/staff\/(\d+)\/code$/.exec(path)) && method === "POST") return adminStaffCode(env, id(m[1]));
  if ((m = /^\/api\/admin\/staff\/(\d+)\/clock$/.exec(path)) && method === "POST") return adminClock(request, env, id(m[1]));
  if (method === "POST" && path === "/api/admin/shifts") return adminAddShift(request, env);
  if ((m = /^\/api\/admin\/shifts\/(\d+)$/.exec(path))) {
    if (method === "PATCH") return adminPatchShift(request, env, id(m[1]));
    if (method === "DELETE") { await env.DB.prepare("DELETE FROM shifts WHERE id = ?").bind(id(m[1])).run(); return json({ ok: true }); }
  }
  if (method === "PUT" && path === "/api/admin/payadj") return adminPayadj(request, env);
  if (method === "PUT" && path === "/api/admin/mail") return saveMailSettings(request, env);
  if (method === "POST" && path === "/api/admin/mail/test") return testMailSettings(request, env);
  if (method === "POST" && path === "/api/admin/mail/status") return mailStatus(request, env);
  if (method === "POST" && path === "/api/admin/subscribers") return addSubscriber(request, env);
  if (method === "POST" && path === "/api/admin/subscribers/all") return bulkSubscribers(request, env);
  if ((m = /^\/api\/admin\/subscribers\/(\d+)$/.exec(path))) {
    if (method === "PATCH") return patchSubscriber(request, env, id(m[1]));
    if (method === "DELETE") { await env.DB.prepare("DELETE FROM subscribers WHERE id = ?").bind(id(m[1])).run(); return json({ ok: true }); }
  }
  if (method === "POST" && path === "/api/admin/newsletters") return saveNewsletter(request, env, 0);
  if (method === "POST" && path === "/api/admin/newsletters/preview") return previewNewsletter(request, env, url);
  if (method === "POST" && path === "/api/admin/newsletters/test") return testNewsletter(request, env, url);
  if ((m = /^\/api\/admin\/newsletters\/(\d+)\/(send|sent)$/.exec(path)) && method === "POST") return m[2] === "send" ? sendNewsletter(request, env, id(m[1]), url) : markNewsletterSent(request, env, id(m[1]));
  if ((m = /^\/api\/admin\/newsletters\/(\d+)$/.exec(path))) {
    if (method === "PUT") return saveNewsletter(request, env, id(m[1]));
    if (method === "DELETE") return deleteNewsletter(env, id(m[1]));
  }
  if (method === "POST" && path === "/api/admin/images") return saveImage(request, env);
  if (method === "POST" && path === "/api/admin/products") return createProduct(request, env);
  if (method === "POST" && path === "/api/admin/promo") return bulkPromo(request, env);
  if ((m = /^\/api\/admin\/products\/(\d+)$/.exec(path))) {
    if (method === "PUT") return updateProduct(request, env, id(m[1]));
    if (method === "DELETE") return deleteProduct(env, id(m[1]));
  }
  if (method === "POST" && path === "/api/admin/banners") return createBanner(request, env);
  if (method === "POST" && path === "/api/admin/banners/order") return orderBanners(request, env);
  if ((m = /^\/api\/admin\/banners\/(\d+)$/.exec(path))) {
    if (method === "PUT") return updateBanner(request, env, id(m[1]));
    if (method === "DELETE") return deleteBanner(env, id(m[1]));
  }
  if (method === "POST" && path === "/api/admin/orders") return shopSale(request, env);
  if ((m = /^\/api\/admin\/orders\/(MOV-\d{6}-[A-Z0-9]{4})\/refund$/.exec(path)) && method === "POST") return refund(request, env, m[1]);
  if ((m = /^\/api\/admin\/orders\/(MOV-\d{6}-[A-Z0-9]{4})\/ask-iban$/.exec(path)) && method === "POST") return askIban(request, env, m[1]);
  if (path === "/api/admin/shipping") { if (method === "GET") return json(await shipConfig(env)); if (method === "PUT") return saveShipping(request, env); }
  if (path === "/api/admin/campaign") { if (method === "GET") return json(await getCampaign(env)); if (method === "PUT") return saveCampaign(request, env); }
  if (method === "POST" && path === "/api/admin/carts/remind-all") return adminRemindAll(env);
  if ((m = /^\/api\/admin\/carts\/(\d+)\/remind$/.exec(path)) && method === "POST") return adminRemindCart(env, url, int(m[1], 1, 1e12, "ID"));
  if ((m = /^\/api\/admin\/carts\/(\d+)$/.exec(path)) && method === "DELETE") { await env.DB.prepare("DELETE FROM carts WHERE id = ?").bind(int(m[1], 1, 1e12, "ID")).run(); return json({ ok: true }); }
  if ((m = /^\/api\/admin\/orders\/(MOV-\d{6}-[A-Z0-9]{4})$/.exec(path))) {
    if (method === "PATCH") return patchOrder(request, env, m[1]);
    if (method === "DELETE") return deleteOrder(env, m[1]);
  }
  if (method === "POST" && path === "/api/admin/expenses") return createExpense(request, env);
  if ((m = /^\/api\/admin\/expenses\/(\d+)$/.exec(path))) {
    if (method === "PUT") return updateExpense(request, env, id(m[1]));
    if (method === "DELETE") { await env.DB.prepare("DELETE FROM expenses WHERE id = ?").bind(id(m[1])).run(); return json({ ok: true }); }
  }
  return fail(404, "Não encontrado");
}

async function route(request, env, ctx) {
  try {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) return await handleApi(request, env, url, ctx);
    if (request.method === "GET" || request.method === "HEAD") {
      if (url.pathname === "/" || url.pathname === "/index.html") return await servePage(request, env, "/index.html");
      if (url.pathname === "/admin" || url.pathname === "/admin/" || url.pathname === "/admin.html") return await servePage(request, env, "/admin.html");
      if (url.pathname === "/ponto" || url.pathname === "/ponto/" || url.pathname === "/ponto.html") return new Response(null, { status: 302, headers: { location: url.origin + "/admin#ponto", "cache-control": "no-store" } });
    }
    return await env.ASSETS.fetch(request);
  } catch (e) {
    if (e instanceof HttpError) return fail(e.status, e.message);
    console.error(e);
    return fail(500, "Erro no servidor");
  }
}
export default {
  async fetch(request, env, ctx) { if (new URL(request.url).pathname.startsWith("/api/")) env = await withMail(env); return secure(await route(request, env, ctx)); },
  // Lembretes de carrinho: só corre se criar um «Cron Trigger» no Cloudflare (ver GUIA). Sem ele, use o botão no painel.
  async scheduled(event, env, ctx) { env = await withMail(env); ctx.waitUntil(runCartReminders(env).catch(e => console.error("carrinhos", e))); },
};
