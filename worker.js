/* Movisom Angola · Cloudflare Worker
   - serve o site (public/) e injecta o catálogo (produtos, descontos, banners) na página
   - recebe encomendas dos clientes
   - API protegida por palavra-passe para o painel /admin */

import { SCHEMA, SEED } from "./sql.js";

const TOKEN_HOURS = 12;
const ICONS = /^[a-z]{2,20}$/;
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
  if (!env.ADMIN_PASSWORD) throw new HttpError(503, "A palavra-passe do painel ainda não foi definida (wrangler secret put ADMIN_PASSWORD).");
  const ip = request.headers.get("cf-connecting-ip") || "local";
  const since = Date.now() - 15 * 60_000;
  let limited = true; // sem tabela "attempts" (antes da preparação) não há limite
  try {
    await env.DB.prepare("DELETE FROM attempts WHERE ts < ?").bind(since).run();
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM attempts WHERE ip = ?").bind(ip).first();
    if (n.n >= 8) throw new HttpError(429, "Demasiadas tentativas. Tente de novo dentro de 15 minutos.");
  } catch (e) { if (e instanceof HttpError) throw e; limited = false; }
  const body = await readJson(request);
  if (!(await safeEqual(String(body.password || ""), env.ADMIN_PASSWORD))) {
    if (limited) await env.DB.prepare("INSERT INTO attempts (ip, ts) VALUES (?, ?)").bind(ip, Date.now()).run();
    throw new HttpError(401, "Palavra-passe errada");
  }
  if (limited) await env.DB.prepare("DELETE FROM attempts WHERE ip = ?").bind(ip).run();
  return json({ token: await makeToken(env), hours: TOKEN_HOURS });
}

/* ---------- catálogo público ---------- */
const parseJson = (s, fallback) => { try { return s ? JSON.parse(s) : fallback; } catch { return fallback; } };
const imgUrl = ref => (ref && ref.startsWith("i:") ? "/api/img/" + ref.slice(2) : ref);

let catalogCache = { at: 0, value: null };
async function catalog(env) {
  if (catalogCache.value && Date.now() - catalogCache.at < 10_000) return catalogCache.value;
  const [p, b] = await env.DB.batch([
    env.DB.prepare("SELECT id,name,category,type,brand,price,icon,options,promo,photo FROM products WHERE active = 1 ORDER BY id"),
    env.DB.prepare("SELECT id,title,text,btn,category,c1,c2,art,image FROM banners WHERE active = 1 ORDER BY pos, id"),
  ]);
  const value = {
    products: p.results.map(r => {
      const o = { id: r.id, name: r.name, category: r.category, type: r.type, brand: r.brand, price: r.price, icon: r.icon };
      const options = parseJson(r.options, null);
      if (options && options.length) o.options = options;
      if (r.promo) o.promo = r.promo;
      if (r.photo) o.photo = imgUrl(r.photo);
      return o;
    }),
    banners: b.results.map(r => ({ ...r, image: imgUrl(r.image) })),
  };
  catalogCache = { at: Date.now(), value };
  return value;
}
const dropCache = () => { catalogCache = { at: 0, value: null }; };

async function servePage(request, env, path) {
  const url = new URL(request.url);
  const res = await env.ASSETS.fetch(new Request(url.origin + path, { headers: request.headers }));
  if (!res.ok) return res;
  if (path === "/admin.html") {
    const h = new Response(res.body, res);
    h.headers.set("cache-control", "no-store"); h.headers.set("x-robots-tag", "noindex, nofollow");
    return h;
  }
  let data;
  try { data = await catalog(env); } catch { data = null; }
  const out = new Response(res.body, res);
  out.headers.set("cache-control", "no-cache");
  if (!data) return out;
  const script = `<script>window.__CATALOG=${JSON.stringify(data).replace(/</g, "\\u003c")};</script>`;
  return new HTMLRewriter().on("head", { element(el) { el.append(script, { html: true }); } }).transform(out);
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
  const used = await env.DB.prepare("SELECT (SELECT COUNT(*) FROM products WHERE photo = ?1) + (SELECT COUNT(*) FROM banners WHERE image = ?1) AS n").bind(ref).first();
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
    category: str(b.category, 60, "Categoria", true),
    type: str(b.type, 80, "Tipo", true),
    brand: str(b.brand, 60, "Marca"),
    price,
    cost: int(b.cost ?? 0, 0, 2_000_000_000, "Custo"),
    icon, options,
    promo: int(b.promo ?? 0, 0, 90, "Desconto"),
    photo: imgRef(b.photo),
    active: b.active === 0 || b.active === false ? 0 : 1,
  };
}
async function createProduct(request, env) {
  const f = productFields(await readJson(request));
  const max = await env.DB.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM products").first();
  const id = max.m + 1;
  await env.DB.prepare("INSERT INTO products (id,name,category,type,brand,price,cost,icon,options,promo,photo,active) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
    .bind(id, f.name, f.category, f.type, f.brand, f.price, f.cost, f.icon, f.options, f.promo, f.photo, f.active).run();
  dropCache();
  return json({ id });
}
async function updateProduct(request, env, id) {
  const old = await env.DB.prepare("SELECT photo FROM products WHERE id = ?").bind(id).first();
  if (!old) throw new HttpError(404, "Produto não encontrado");
  const f = productFields(await readJson(request));
  await env.DB.prepare("UPDATE products SET name=?,category=?,type=?,brand=?,price=?,cost=?,icon=?,options=?,promo=?,photo=?,active=?,updated_at=datetime('now') WHERE id=?")
    .bind(f.name, f.category, f.type, f.brand, f.price, f.cost, f.icon, f.options, f.promo, f.photo, f.active, id).run();
  if (old.photo !== f.photo) await dropOrphan(env, old.photo);
  dropCache();
  return json({ ok: true });
}
async function deleteProduct(env, id) {
  const old = await env.DB.prepare("SELECT photo FROM products WHERE id = ?").bind(id).first();
  await env.DB.prepare("DELETE FROM products WHERE id = ?").bind(id).run();
  if (old) await dropOrphan(env, old.photo);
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
    where = "WHERE category = ?" + (b.brand ? " AND brand = ?" : "");
    args = [str(b.category, 60, "Categoria")].concat(b.brand ? [str(b.brand, 60, "Marca")] : []);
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
    category: str(b.category || "Todos", 60, "Categoria"),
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
async function buildItems(env, rawItems) {
  if (!Array.isArray(rawItems) || !rawItems.length || rawItems.length > 50) throw bad("Carrinho vazio ou demasiado grande");
  const ids = [...new Set(rawItems.map(i => int(i.id, 1, 1e9, "Produto")))];
  const rows = await env.DB.prepare(`SELECT id, name, cost FROM products WHERE id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all();
  const byId = new Map(rows.results.map(r => [r.id, r]));
  return rawItems.map(i => {
    const p = byId.get(Number(i.id));
    if (!p) throw bad("Um dos produtos já não existe");
    return {
      id: p.id, name: str(i.name || p.name, 200, "Nome do produto", true), opt: str(i.opt, 200, "Opção"),
      qty: int(i.qty, 1, 999, "Quantidade"), price: int(i.price, 0, 2_000_000_000, "Preço"), cost: p.cost,
    };
  });
}
const totalOf = items => items.reduce((t, i) => t + i.price * i.qty, 0);

async function customerOrder(request, env) {
  const b = await readJson(request);
  const ref = str(b.ref, 20, "Referência", true);
  if (!/^MOV-\d{6}-[A-Z0-9]{4}$/.test(ref)) throw bad("Referência inválida");
  const name = str(b.name, 100, "Nome", true), phone = str(b.phone, 30, "Telefone", true);
  const items = await buildItems(env, b.items);
  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM orders WHERE phone = ? AND created_at > datetime('now','-1 hour')").bind(phone).first();
  if (recent.n >= 10) throw new HttpError(429, "Demasiadas encomendas seguidas");
  const existing = await env.DB.prepare("SELECT status FROM orders WHERE id = ?").bind(ref).first();
  if (existing && existing.status !== "pendente") throw new HttpError(409, "Esta encomenda já foi processada");
  const row = [name, phone, str(b.address, 300, "Morada"), str(b.method, 40, "Pagamento"), str(b.delivery, 60, "Entrega"), str(b.notes, 500, "Observações"), JSON.stringify(items), totalOf(items)];
  if (existing) {
    await env.DB.prepare("UPDATE orders SET name=?,phone=?,address=?,method=?,delivery=?,notes=?,items=?,total=? WHERE id=?").bind(...row, ref).run();
  } else {
    await env.DB.prepare("INSERT INTO orders (id,source,status,name,phone,address,method,delivery,notes,items,total) VALUES (?, 'online','pendente',?,?,?,?,?,?,?,?)").bind(ref, ...row).run();
  }
  return json({ ok: true, ref, total: totalOf(items) });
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
  await env.DB.prepare("INSERT INTO orders (id,source,status,name,phone,address,method,delivery,notes,items,total,paid_at) VALUES (?, 'loja', ?, ?, ?, '', ?, 'Na loja', ?, ?, ?, ?)")
    .bind(id, status, str(b.name, 100, "Nome"), str(b.phone, 30, "Telefone"), str(b.method || "loja", 40, "Pagamento"), str(b.notes, 500, "Observações"),
      JSON.stringify(items), totalOf(items), status === "pago" || status === "entregue" ? new Date().toISOString().slice(0, 19).replace("T", " ") : null).run();
  return json({ ok: true, id });
}
async function patchOrder(request, env, id) {
  const b = await readJson(request);
  const o = await env.DB.prepare("SELECT status, paid_at FROM orders WHERE id = ?").bind(id).first();
  if (!o) throw new HttpError(404, "Encomenda não encontrada");
  const status = b.status === undefined ? o.status : b.status;
  if (!STATUSES.includes(status)) throw bad("Estado inválido");
  if (status === "cancelado") {
    const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM refunds WHERE order_id = ?").bind(id).first();
    if (r.n) throw bad("Esta encomenda já tem devoluções; não pode ser cancelada");
  }
  const paidAt = (status === "pago" || status === "entregue") ? (o.paid_at || new Date().toISOString().slice(0, 19).replace("T", " ")) : null;
  await env.DB.prepare("UPDATE orders SET status = ?, paid_at = ?, notes = COALESCE(?, notes) WHERE id = ?")
    .bind(status, paidAt, b.notes === undefined ? null : str(b.notes, 500, "Observações"), id).run();
  return json({ ok: true });
}
async function deleteOrder(env, id) {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM refunds WHERE order_id = ?").bind(id).first();
  if (r.n) throw bad("Esta encomenda tem devoluções registadas e não pode ser apagada");
  await env.DB.prepare("DELETE FROM orders WHERE id = ?").bind(id).run();
  return json({ ok: true });
}
async function refund(request, env, id) {
  const b = await readJson(request);
  const o = await env.DB.prepare("SELECT status, total, items FROM orders WHERE id = ?").bind(id).first();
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
  return json({ ok: true, id: r.meta.last_row_id, cost_back: costBack });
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
  return json({ ok: true, seeded });
}

/* ---------- painel: tudo de uma vez ---------- */
async function adminData(env) {
  try { await env.DB.prepare("SELECT 1 FROM products LIMIT 1").first(); }
  catch { return json({ error: "A base de dados ainda está vazia.", setup: true }, 503); }
  const [p, b, o, r, e] = await env.DB.batch([
    env.DB.prepare("SELECT * FROM products ORDER BY id"),
    env.DB.prepare("SELECT * FROM banners ORDER BY pos, id"),
    env.DB.prepare("SELECT * FROM orders ORDER BY created_at DESC LIMIT 3000"),
    env.DB.prepare("SELECT * FROM refunds ORDER BY created_at DESC"),
    env.DB.prepare("SELECT * FROM expenses ORDER BY date DESC, id DESC"),
  ]);
  return json({
    products: p.results.map(x => ({ ...x, options: parseJson(x.options, []) })),
    banners: b.results,
    orders: o.results.map(x => ({ ...x, items: parseJson(x.items, []) })),
    refunds: r.results.map(x => ({ ...x, items: parseJson(x.items, []) })),
    expenses: e.results,
  });
}

/* ---------- router ---------- */
async function handleApi(request, env, url) {
  const path = url.pathname, method = request.method;
  let m;
  if (method === "GET" && path === "/api/catalog") {
    let data; try { data = await catalog(env); } catch { data = { products: [], banners: [] }; }
    return json(data, 200, { "cache-control": "public, max-age=10" });
  }
  if (method === "GET" && (m = /^\/api\/img\/([a-f0-9]{12,32})$/.exec(path))) return serveImage(env, m[1]);
  if (method === "POST" && path === "/api/orders") return customerOrder(request, env);
  if (method === "POST" && path === "/api/admin/login") return login(request, env);
  if (!path.startsWith("/api/admin/")) return fail(404, "Não encontrado");
  if (!(await isAuthed(request, env))) return fail(401, "Sessão inválida. Entre de novo.");

  const id = s => int(s, 1, 1e12, "ID");
  if (method === "GET" && path === "/api/admin/data") return adminData(env);
  if (method === "POST" && path === "/api/admin/setup") return setup(request, env);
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

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.pathname.startsWith("/api/")) return await handleApi(request, env, url);
      if (request.method === "GET" || request.method === "HEAD") {
        if (url.pathname === "/" || url.pathname === "/index.html") return await servePage(request, env, "/index.html");
        if (url.pathname === "/admin" || url.pathname === "/admin/" || url.pathname === "/admin.html") return await servePage(request, env, "/admin.html");
      }
      return env.ASSETS.fetch(request);
    } catch (e) {
      if (e instanceof HttpError) return fail(e.status, e.message);
      console.error(e);
      return fail(500, "Erro no servidor");
    }
  },
};
