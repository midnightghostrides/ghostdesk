// Ghostdesk API — Cloudflare Worker + D1.
// Accounts (owner / manager / cashier) that sign in with an emailed one-time code, one restaurant per owner, server-side stock and cost logic.
const DAY = 864e5;
const ROLES = ["owner", "manager", "cashier"];
const TYPES = { item: ["owner", "manager"], ing: ["owner", "manager"], cat: ["owner", "manager"], expense: ["owner"] };
const CASHIER_TYPES = ["item", "ing", "cat"];
const MANAGER_HIDDEN = ["expense", "log"];

class HttpError extends Error { constructor(status, code) { super(code); this.status = status; this.code = code; } }
const fail = (status, code) => { throw new HttpError(status, code); };
const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const rid = (n = 16) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const safeEq = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
const emailOk = e => typeof e === "string" && e.length <= 160 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const str = (v, max = 200) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const num = (v, min = -1e9, max = 1e9) => { const n = Number(v); if (!Number.isFinite(n)) return null; return Math.min(max, Math.max(min, n)); };
const r2 = n => Math.round(n * 100) / 100;

/* ---------- cost engine (same rules as the app) ---------- */
const toBase = (q, u) => (u === "kg" || u === "l") ? q / 1000 : q;
const effCost = g => (g.cost || 0) / Math.max(0.01, 1 - (g.waste || 0) / 100);
function itemCost(it, I, G, d = 0) { if (!it || d > 4) return 0; return (it.pack || 0) + (it.recipe || []).reduce((a, l) => a + (l.item ? itemCost(I[l.item], I, G, d + 1) * l.qty : (G[l.ing] ? effCost(G[l.ing]) * toBase(l.qty, G[l.ing].unit) : 0)), 0); }
function needs(it, I, G, mult, acc, d = 0) { if (!it || d > 4) return acc; for (const l of it.recipe || []) { if (l.item) needs(I[l.item], I, G, mult * l.qty, acc, d + 1); else if (G[l.ing]) acc[l.ing] = (acc[l.ing] || 0) + toBase(l.qty, G[l.ing].unit) * mult; } return acc; }

/* ---------- helpers ---------- */
async function limit(env, key, max, windowMs) {
  const now = Date.now();
  const row = await env.DB.prepare("INSERT INTO hits(k,n,exp) VALUES(?1,1,?2) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN exp < ?3 THEN 1 ELSE n + 1 END, exp = CASE WHEN exp < ?3 THEN ?2 ELSE exp END RETURNING n").bind(key, now + windowMs, now).first();
  if (row && row.n > max) fail(429, "too_many");
}
async function newSession(env, uid) {
  const tok = rid(32);
  await env.DB.prepare("INSERT INTO sessions(tok,uid,exp) VALUES(?,?,?)").bind(await sha(tok), uid, Date.now() + 30 * DAY).run();
  return tok;
}
async function auth(req, env) {
  const h = req.headers.get("Authorization") || "";
  const tok = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!tok || tok.length > 100) fail(401, "auth");
  const u = await env.DB.prepare("SELECT u.id,u.org,u.email,u.name,u.role,u.active,s.exp FROM sessions s JOIN users u ON u.id = s.uid WHERE s.tok = ?").bind(await sha(tok)).first();
  if (!u || !u.active || u.exp < Date.now()) fail(401, "auth");
  u.tokHash = await sha(tok);
  return u;
}
const need = (u, roles) => { if (!roles.includes(u.role)) fail(403, "forbidden"); };
const pubUser = u => ({ id: u.id, email: u.email, name: u.name, role: u.role });
async function orgOf(env, id) { const o = await env.DB.prepare("SELECT id,name,cfg,counter,updated FROM orgs WHERE id = ?").bind(id).first(); if (!o) fail(404, "org"); return { ...o, cfg: JSON.parse(o.cfg) }; }
async function loadIG(env, org) {
  const { results } = await env.DB.prepare("SELECT type,id,json FROM ent WHERE org = ? AND type IN ('item','ing') AND deleted = 0").bind(org).all();
  const I = {}, G = {}; for (const r of results) (r.type === "item" ? I : G)[r.id] = JSON.parse(r.json); return { I, G };
}
async function entsByIds(env, org, type, ids) {
  if (!ids.length) return [];
  const { results } = await env.DB.prepare("SELECT type,id,json,deleted FROM ent WHERE org = ?1 AND type = ?2 AND id IN (SELECT value FROM json_each(?3))").bind(org, type, JSON.stringify(ids)).all();
  return results.map(r => ({ type: r.type, id: r.id, json: JSON.parse(r.json), deleted: r.deleted }));
}
const ID = /^[\w-]{1,40}$/, DATE = /^\d{4}-\d{2}-\d{2}$/;
const idOk = v => typeof v === "string" && ID.test(v);
const names = n => { n = n && typeof n === "object" ? n : {}; const o = { ka: str(n.ka, 80), en: str(n.en, 80), fr: str(n.fr, 80) }; o.en ||= o.fr || o.ka; o.ka ||= o.en; o.fr ||= o.en; return o; };
const EXP_CATS = ["e_rent", "e_salary", "e_util", "e_mkt", "e_soft", "e_other"], REASONS = ["r_spoil", "r_drop", "r_expired", "r_staff", "r_other", "variance"];
// every stored entity is rebuilt field by field: nothing unknown or malformed reaches other users' screens
function clean(type, j) {
  if (!j || typeof j !== "object" || Array.isArray(j)) fail(400, "bad_json");
  if (JSON.stringify(j).length > 20000) fail(413, "too_big");
  const id = idOk(j.id) ? j.id : null;
  switch (type) {
    case "ing": return { id, name: names(j.name), unit: ["kg", "l", "pcs"].includes(j.unit) ? j.unit : "kg", cost: num(j.cost, 0, 1e6) ?? 0, waste: num(j.waste, 0, 90) ?? 0, stock: num(j.stock, -1e7, 1e7) ?? 0, min: num(j.min, 0, 1e7) ?? 0, sup: str(j.sup, 80) };
    case "item": return { id, cat: idOk(j.cat) ? j.cat : "", em: "", name: names(j.name), price: num(j.price, 0, 1e6) ?? 0, pack: num(j.pack, 0, 1e4) ?? 0, active: j.active !== false,
      recipe: (Array.isArray(j.recipe) ? j.recipe : []).slice(0, 60).map(l => l && idOk(l.item) ? { item: l.item, qty: num(l.qty, 0, 1e5) ?? 0 } : l && idOk(l.ing) ? { ing: l.ing, qty: num(l.qty, 0, 1e5) ?? 0 } : null).filter(Boolean) };
    case "cat": return { id, em: "", name: names(j.name) };
    case "expense": return { id, name: str(j.name, 80), cat: EXP_CATS.includes(j.cat) ? j.cat : "e_other", amount: num(j.amount, 0, 1e9) ?? 0, period: j.period === "once" ? "once" : "monthly", date: DATE.test(j.date) ? j.date : new Date().toISOString().slice(0, 10) };
    case "purchase": return { id, date: DATE.test(j.date) ? j.date : new Date().toISOString().slice(0, 10), sup: str(j.sup, 80), inv: str(j.inv, 60),
      lines: (Array.isArray(j.lines) ? j.lines : []).slice(0, 80).map(l => l && idOk(l.ing) ? { ing: l.ing, qty: num(l.qty, 0, 1e6) ?? 0, total: num(l.total, 0, 1e9) ?? 0 } : null).filter(Boolean) };
    case "waste": return { id, date: DATE.test(j.date) ? j.date : new Date().toISOString().slice(0, 10), ing: idOk(j.ing) ? j.ing : "", qty: num(j.qty, 0, 1e6) ?? 0, reason: REASONS.includes(j.reason) ? j.reason : "r_other", cost: num(j.cost, 0, 1e9) ?? 0 };
  }
  fail(400, "type");
}
const OTYPES = ["here", "away", "deliv"], OST = ["new", "prep", "ready", "done"];
function cleanOrder(o) {
  if (!o || typeof o !== "object" || !Number.isInteger(o.id) || !Number.isFinite(o.t) || !Array.isArray(o.lines)) return null;
  const lines = o.lines.slice(0, 60).filter(l => Array.isArray(l) && idOk(l[0])).map(([id, q, p, c]) => [id, num(q, 0, 999) ?? 0, num(p, 0, 1e6) ?? 0, num(c, 0, 1e6) ?? 0]);
  const x = { id: o.id, t: Math.round(o.t), pay: o.pay === "cash" ? "cash" : "card", disc: num(o.disc, 0, 50) ?? 0, lines, by: str(o.by, 80), type: OTYPES.includes(o.type) ? o.type : "here", st: "done" };
  if (o.void && typeof o.void === "object") x.void = { by: str(o.void.by, 80), t: num(o.void.t, 0, 1e14) ?? 0, reason: str(o.void.reason, 120) };
  return x;
}
async function log(env, u, act, detail) {
  const now = Date.now(), e = { id: "l" + rid(6), t: now, by: u.name, role: u.role, act: str(act, 40), d: str(detail, 200) };
  await env.DB.prepare("INSERT INTO ent(org,type,id,json,updated) VALUES(?,?,?,?,?)").bind(u.org, "log", e.id, JSON.stringify(e), now).run();
}

/* ---------- handlers ---------- */
const H = {};
const MAILT = {
  ka: { subj: c => `${c} — Ghostdesk-ის შესვლის კოდი`, head: "შესვლის კოდი", body: "შეიყვანე ეს კოდი Ghostdesk-ში. მოქმედებს 10 წუთი.", ignore: "თუ შენ არ გითხოვია, უბრალოდ წაშალე ეს წერილი." },
  en: { subj: c => `${c} is your Ghostdesk sign-in code`, head: "Your sign-in code", body: "Enter this code in Ghostdesk. It works for 10 minutes.", ignore: "If you didn't ask for it, just delete this email." },
  fr: { subj: c => `${c} est votre code de connexion Ghostdesk`, head: "Votre code de connexion", body: "Saisissez ce code dans Ghostdesk. Il est valable 10 minutes.", ignore: "Si vous ne l'avez pas demandé, supprimez simplement cet e-mail." },
};
// Resend (any address) when RESEND_KEY is set; otherwise, or if Resend fails, Cloudflare Email Sending (verified addresses only)
async function sendMail(env, to, m) {
  if (env.RESEND_KEY) {
    try {
      const r = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { Authorization: "Bearer " + env.RESEND_KEY, "Content-Type": "application/json" },
        body: JSON.stringify({ from: "Ghostdesk <" + (env.RESEND_FROM || env.FROM) + ">", to: [to], subject: m.subject, html: m.html, text: m.text }),
      });
      if (r.ok) return "resend";
      console.error("resend", r.status, (await r.text()).slice(0, 300));
    } catch (e) { console.error("resend error", e && e.message); }
  }
  await env.EMAIL.send({ to, from: { email: env.FROM, name: "Ghostdesk" }, subject: m.subject, html: m.html, text: m.text });
  return "cloudflare";
}

function codeMail(lang, code) {
  const m = MAILT[lang] || MAILT.en;
  const html = `<!doctype html><html><body style="margin:0;background:#f4f3fa;padding:28px 12px;font-family:'Segoe UI',Helvetica,Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center"><table role="presentation" width="440" cellpadding="0" cellspacing="0" style="max-width:440px;width:100%;background:#ffffff;border-radius:16px;border:1px solid #e6e3f3">
<tr><td style="padding:26px 28px 8px;font:700 15px/1 'Segoe UI',Helvetica,Arial,sans-serif;color:#16142a">Ghostdesk</td></tr>
<tr><td style="padding:6px 28px 0;font:700 22px/1.3 'Segoe UI',Helvetica,Arial,sans-serif;color:#16142a">${m.head}</td></tr>
<tr><td style="padding:18px 28px"><div style="font:700 34px/1 'Consolas','Courier New',monospace;letter-spacing:10px;color:#5b4ce0;background:#f1efff;border-radius:12px;padding:18px 0;text-align:center">${code}</div></td></tr>
<tr><td style="padding:0 28px 8px;font:400 14px/1.5 'Segoe UI',Helvetica,Arial,sans-serif;color:#3c3a52">${m.body}</td></tr>
<tr><td style="padding:0 28px 26px;font:400 12px/1.5 'Segoe UI',Helvetica,Arial,sans-serif;color:#8a87a3">${m.ignore}</td></tr>
</table><p style="font:400 11px/1.5 'Segoe UI',Helvetica,Arial,sans-serif;color:#a3a0b8;margin:14px 0 0">Ghostdesk · Midnight Ghost Studio · midnightghost.shop</p></td></tr></table></body></html>`;
  return { subject: m.subj(code), html, text: `${m.head}: ${code}\n\n${m.body}\n${m.ignore}\n\nGhostdesk · Midnight Ghost Studio` };
}
H["POST /auth/code"] = async (req, env, body) => {
  const ip = req.headers.get("CF-Connecting-IP") || "?";
  await limit(env, "code-ip:" + ip, 12, 600e3);
  const email = str(body.email, 160).toLowerCase(), purpose = body.purpose === "signup" ? "signup" : "login", lang = ["ka", "en", "fr"].includes(body.lang) ? body.lang : "en";
  if (!emailOk(email)) fail(400, "fields");
  const now = Date.now(), prev = await env.DB.prepare("SELECT created FROM codes WHERE email = ?").bind(email).first();
  if (prev && prev.created > now - 55e3) fail(429, "wait");
  await limit(env, "code-em:" + email, 6, 3600e3);
  const user = await env.DB.prepare("SELECT id, active FROM users WHERE email = ?").bind(email).first();
  let data = null;
  if (purpose === "login") { if (!user || !user.active) fail(404, "no_account"); }
  else {
    if (user) fail(409, "email_taken");
    const org = str(body.org, 80), name = str(body.name, 80); if (!org || !name) fail(400, "fields");
    data = { org, name, cur: ["GEL", "EUR", "USD"].includes(body.cur) ? body.cur : "GEL", vat: num(body.vat, 0, 40) ?? 18 };
  }
  const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
  await env.DB.prepare("INSERT INTO codes(email, hash, exp, tries, purpose, data, created) VALUES(?,?,?,0,?,?,?) ON CONFLICT(email) DO UPDATE SET hash = excluded.hash, exp = excluded.exp, tries = 0, purpose = excluded.purpose, data = excluded.data, created = excluded.created")
    .bind(email, await sha(email + ":" + code), now + 10 * 60e3, purpose, data ? JSON.stringify(data) : null, now).run();
  const m = codeMail(lang, code);
  try { await sendMail(env, email, m); }
  catch (e) { console.error("send failed", e && e.message); await env.DB.prepare("DELETE FROM codes WHERE email = ?").bind(email).run(); fail(502, "email_failed"); }
  return { ok: true };
};
H["POST /auth/verify"] = async (req, env, body) => {
  await limit(env, "verify-ip:" + (req.headers.get("CF-Connecting-IP") || "?"), 30, 600e3);
  const email = str(body.email, 160).toLowerCase(), code = String(body.code || "").replace(/\D/g, "");
  const row = await env.DB.prepare("SELECT * FROM codes WHERE email = ?").bind(email).first();
  const now = Date.now();
  if (!row || row.exp < now || code.length !== 6) fail(401, "bad_code");
  if (!safeEq(await sha(email + ":" + code), row.hash)) {
    if (row.tries + 1 >= 5) await env.DB.prepare("DELETE FROM codes WHERE email = ?").bind(email).run();
    else await env.DB.prepare("UPDATE codes SET tries = tries + 1 WHERE email = ?").bind(email).run();
    fail(401, "bad_code");
  }
  await env.DB.prepare("DELETE FROM codes WHERE email = ?").bind(email).run();
  if (row.purpose === "signup") {
    if (await env.DB.prepare("SELECT 1 FROM users WHERE email = ?").bind(email).first()) fail(409, "email_taken");
    const d = JSON.parse(row.data || "{}"), oid = "o" + rid(8), uid = "u" + rid(8);
    const cfg = { name: d.org || "Ghostdesk", cur: d.cur || "GEL", vat: d.vat ?? 18, target: 33 };
    await env.DB.batch([
      env.DB.prepare("INSERT INTO orgs(id,name,cfg,counter,updated,created) VALUES(?,?,?,1001,?,?)").bind(oid, cfg.name, JSON.stringify(cfg), now, now),
      env.DB.prepare("INSERT INTO users(id,org,email,name,role,hash,salt,created) VALUES(?,?,?,?,'owner','','',?)").bind(uid, oid, email, d.name || email, now),
    ]);
    return { token: await newSession(env, uid), user: { id: uid, email, name: d.name || email, role: "owner" }, created: true };
  }
  const u = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
  if (!u || !u.active) fail(401, "bad_code");
  await env.DB.prepare("DELETE FROM sessions WHERE uid = ?1 AND (exp < ?2 OR tok NOT IN (SELECT tok FROM sessions WHERE uid = ?1 ORDER BY exp DESC LIMIT 9))").bind(u.id, now).run();
  return { token: await newSession(env, u.id), user: pubUser(u) };
};
H["POST /auth/logout"] = async (req, env) => { const u = await auth(req, env); await env.DB.prepare("DELETE FROM sessions WHERE tok = ?").bind(u.tokHash).run(); return { ok: true }; };
H["POST /auth/logout-all"] = async (req, env) => { const u = await auth(req, env); await env.DB.prepare("DELETE FROM sessions WHERE uid = ?").bind(u.id).run(); return { ok: true }; };
H["GET /me"] = async (req, env) => { const u = await auth(req, env); const o = await orgOf(env, u.org); return { user: pubUser(u), org: { id: o.id, name: o.name } }; };

function orderFloor(u, from) { const min = u.role === "cashier" ? Date.now() - 36 * 3600e3 : Date.now() - 400 * DAY; return Math.max(min, Number(from) || 0); }
H["GET /state"] = async (req, env, body, url) => {
  const u = await auth(req, env); const o = await orgOf(env, u.org), now = Date.now();
  const from = orderFloor(u, url.searchParams.get("from") || now - 120 * DAY);
  const [ents, orders] = await Promise.all([
    env.DB.prepare("SELECT type,id,json FROM ent WHERE org = ? AND deleted = 0").bind(u.org).all(),
    env.DB.prepare("SELECT json FROM orders WHERE org = ? AND t >= ? ORDER BY t").bind(u.org, from).all(),
  ]);
  return { now, user: pubUser(u), cfg: o.cfg, counter: o.counter, ents: ents.results.filter(r => visible(u, r.type)).map(r => ({ type: r.type, id: r.id, json: JSON.parse(r.json) })), orders: orders.results.map(r => JSON.parse(r.json)) };
};
const visible = (u, type) => u.role === "owner" || (u.role === "manager" && !MANAGER_HIDDEN.includes(type)) || (u.role === "cashier" && CASHIER_TYPES.includes(type));
H["GET /changes"] = async (req, env, body, url) => {
  const u = await auth(req, env), now = Date.now(), since = Math.max(0, Number(url.searchParams.get("since")) || 0) - 3000;
  const from = orderFloor(u, 0);
  const [o, ents, orders] = await Promise.all([
    orgOf(env, u.org),
    env.DB.prepare("SELECT type,id,json,deleted FROM ent WHERE org = ? AND updated > ?").bind(u.org, since).all(),
    env.DB.prepare("SELECT json FROM orders WHERE org = ? AND created > ? AND t >= ? ORDER BY t").bind(u.org, since, from).all(),
  ]);
  return { now, cfg: o.updated > since ? o.cfg : undefined, counter: o.counter, ents: ents.results.filter(r => visible(u, r.type)).map(r => ({ type: r.type, id: r.id, json: JSON.parse(r.json), deleted: r.deleted })), orders: orders.results.map(r => JSON.parse(r.json)) };
};

H["POST /orders"] = async (req, env, body) => {
  const u = await auth(req, env);
  const pay = body.pay === "cash" ? "cash" : body.pay === "card" ? "card" : fail(400, "pay");
  const disc = num(body.disc, 0, u.role === "cashier" ? 15 : 50) ?? 0;
  if (!Array.isArray(body.lines) || !body.lines.length || body.lines.length > 60 || !body.lines.every(l => Array.isArray(l) && idOk(l[0]))) fail(400, "lines");
  const type = OTYPES.includes(body.type) ? body.type : "here", table = str(body.table, 12), note = str(body.note, 160);
  const cid = typeof body.cid === "string" && /^[\w-]{6,40}$/.test(body.cid) ? body.cid : null;
  if (cid) { const ex = await env.DB.prepare("SELECT json FROM orders WHERE org = ? AND cid = ?").bind(u.org, cid).first(); if (ex) { const o = JSON.parse(ex.json); return { order: o, dup: true, changes: { ents: [], orders: [o] } }; } }
  const { I, G } = await loadIG(env, u.org);
  const lines = [], dec = {};
  for (const [id, qRaw] of body.lines) {
    const it = I[id], q = num(qRaw, 1, 999); if (!it || !q) fail(400, "item");
    lines.push([id, Math.round(q), it.price, r2(itemCost(it, I, G))]);
    needs(it, I, G, Math.round(q), dec);
  }
  const now = Date.now(), ct = Number(body.t), t = Number.isFinite(ct) && ct > now - 7 * DAY && ct < now + 5 * 60e3 ? Math.round(ct) : now;
  const c = await env.DB.prepare("UPDATE orgs SET counter = counter + 1 WHERE id = ? RETURNING counter - 1 AS n").bind(u.org).first();
  const order = { id: c.n, t, pay, disc, lines, by: u.name, type, st: "new", ...(table ? { table } : {}), ...(note ? { note } : {}), ...(cid ? { cid } : {}), ...(t < now - 60e3 ? { offline: 1 } : {}) };
  try { await env.DB.batch([
    env.DB.prepare("INSERT INTO orders(org,id,t,json,created,cid) VALUES(?,?,?,?,?,?)").bind(u.org, order.id, t, JSON.stringify(order), now, cid),
    env.DB.prepare("UPDATE ent SET json = json_set(json, '$.stock', round(json_extract(json, '$.stock') - d.v, 3)), updated = ?1 FROM (SELECT key AS k, value AS v FROM json_each(?2)) AS d WHERE ent.org = ?3 AND ent.type = 'ing' AND ent.id = d.k").bind(now, JSON.stringify(dec), u.org),
  ]); } catch (e) {
    if (cid && /UNIQUE/i.test(String(e && e.message))) { const ex = await env.DB.prepare("SELECT json FROM orders WHERE org = ? AND cid = ?").bind(u.org, cid).first(); if (ex) { const o = JSON.parse(ex.json); return { order: o, dup: true, changes: { ents: [], orders: [o] } }; } }
    throw e;
  }
  return { order, changes: { ents: await entsByIds(env, u.org, "ing", Object.keys(dec)), orders: [order] }, counter: c.n + 1 };
};

// kitchen status: new -> prep -> ready -> done. "created" doubles as the change marker that /changes reads.
H["POST /orders/status"] = async (req, env, body, url, [id]) => {
  const u = await auth(req, env), st = OST.includes(body.st) ? body.st : fail(400, "fields"), n = Number(id);
  if (!Number.isInteger(n)) fail(400, "id");
  const row = await env.DB.prepare("UPDATE orders SET json = json_set(json, '$.st', ?1), created = ?2 WHERE org = ?3 AND id = ?4 RETURNING json").bind(st, Date.now(), u.org, n).first();
  if (!row) fail(404, "order");
  const o = JSON.parse(row.json); return { changes: { ents: [], orders: [o] } };
};
// void / refund: owner or manager, with a reason; ingredients go back to stock; the sale stays in history, marked void
H["POST /orders/void"] = async (req, env, body, url, [id]) => {
  const u = await auth(req, env); need(u, ["owner", "manager"]);
  const n = Number(id), reason = str(body.reason, 120); if (!Number.isInteger(n) || !reason) fail(400, "fields");
  const row = await env.DB.prepare("SELECT json FROM orders WHERE org = ? AND id = ?").bind(u.org, n).first(); if (!row) fail(404, "order");
  const o = JSON.parse(row.json); if (o.void) fail(409, "already");
  const { I, G } = await loadIG(env, u.org), back = {};
  for (const [iid, q] of o.lines) needs(I[iid], I, G, q, back);
  const now = Date.now(); o.void = { by: u.name, t: now, reason }; o.st = "done";
  await env.DB.batch([
    env.DB.prepare("UPDATE orders SET json = ?1, created = ?2 WHERE org = ?3 AND id = ?4").bind(JSON.stringify(o), now, u.org, n),
    env.DB.prepare("UPDATE ent SET json = json_set(json, '$.stock', round(json_extract(json, '$.stock') + d.v, 3)), updated = ?1 FROM (SELECT key AS k, value AS v FROM json_each(?2)) AS d WHERE ent.org = ?3 AND ent.type = 'ing' AND ent.id = d.k").bind(now, JSON.stringify(back), u.org),
  ]);
  const total = r2(o.lines.reduce((a, l) => a + l[1] * l[2], 0) * (1 - (o.disc || 0) / 100));
  await log(env, u, "void", `#${n} · ${total} · ${reason}`);
  return { changes: { ents: await entsByIds(env, u.org, "ing", Object.keys(back)), orders: [o] } };
};

H["PUT /ent"] = async (req, env, body, url, [type, id]) => {
  const u = await auth(req, env); if (!TYPES[type]) fail(404, "type"); need(u, TYPES[type]);
  if (!/^[\w-]{1,40}$/.test(id || "")) fail(400, "id");
  const j = clean(type, body.json); j.id = id; const now = Date.now();
  if (type === "item") { const old = await env.DB.prepare("SELECT json FROM ent WHERE org = ? AND type = 'item' AND id = ? AND deleted = 0").bind(u.org, id).first();
    if (!old) await log(env, u, "item_new", `${j.name.en} · ${j.price}`); else { const p = JSON.parse(old.json).price; if (p !== j.price) await log(env, u, "price", `${j.name.en} · ${p} → ${j.price}`); } }
  await env.DB.prepare(`INSERT INTO ent(org,type,id,json,updated,deleted) VALUES(?1,?2,?3,?4,?5,0)
    ON CONFLICT(org,type,id) DO UPDATE SET json = CASE WHEN excluded.type = 'ing' AND ent.deleted = 0 THEN json_set(excluded.json, '$.stock', json_extract(ent.json, '$.stock')) ELSE excluded.json END, updated = excluded.updated, deleted = 0`)
    .bind(u.org, type, id, JSON.stringify(j), now).run();
  return { changes: { ents: await entsByIds(env, u.org, type, [id]) } };
};
H["DELETE /ent"] = async (req, env, body, url, [type, id]) => {
  const u = await auth(req, env); if (!TYPES[type]) fail(404, "type"); need(u, TYPES[type]);
  const old = await env.DB.prepare("SELECT json FROM ent WHERE org = ? AND type = ? AND id = ? AND deleted = 0").bind(u.org, type, id).first(); if (!old) fail(404, "ent");
  await env.DB.prepare("UPDATE ent SET deleted = 1, updated = ? WHERE org = ? AND type = ? AND id = ?").bind(Date.now(), u.org, type, id).run();
  const oj = JSON.parse(old.json); await log(env, u, "delete", `${type} · ${oj.name?.en || oj.name || id}`);
  return { changes: { ents: [{ type, id, deleted: 1 }] } };
};
H["POST /purchases"] = async (req, env, body) => {
  const u = await auth(req, env); need(u, TYPES.purchase);
  const lines = (Array.isArray(body.lines) ? body.lines : []).filter(l => l && idOk(l.ing)).map(l => ({ ing: l.ing, qty: num(l.qty, 0, 1e6), total: num(l.total, 0, 1e9) })).filter(l => l.ing && l.qty > 0 && l.total > 0).slice(0, 80);
  if (!lines.length) fail(400, "lines");
  const now = Date.now(), p = { id: "p" + rid(5), date: /^\d{4}-\d{2}-\d{2}$/.test(body.date) ? body.date : new Date().toISOString().slice(0, 10), sup: str(body.sup, 80), inv: str(body.inv, 60), lines };
  await env.DB.batch([
    env.DB.prepare("INSERT INTO ent(org,type,id,json,updated) VALUES(?,?,?,?,?)").bind(u.org, "purchase", p.id, JSON.stringify(p), now),
    env.DB.prepare(`UPDATE ent SET json = json_set(json,
        '$.cost', round((max(json_extract(json,'$.stock'),0) * json_extract(json,'$.cost') + p.total) / (max(json_extract(json,'$.stock'),0) + p.qty), 4),
        '$.stock', round(json_extract(json,'$.stock') + p.qty, 3),
        '$.sup', coalesce(nullif(json_extract(json,'$.sup'), ''), ?4)), updated = ?1
      FROM (SELECT json_extract(value,'$.ing') AS ing, sum(json_extract(value,'$.qty')) AS qty, sum(json_extract(value,'$.total')) AS total FROM json_each(?2) GROUP BY 1) AS p
      WHERE ent.org = ?3 AND ent.type = 'ing' AND ent.id = p.ing`).bind(now, JSON.stringify(lines), u.org, p.sup),
  ]);
  return { changes: { ents: [{ type: "purchase", id: p.id, json: p }, ...await entsByIds(env, u.org, "ing", [...new Set(lines.map(l => l.ing))])] } };
};
H["POST /wastes"] = async (req, env, body) => {
  const u = await auth(req, env); need(u, TYPES.waste);
  const { G } = await loadIG(env, u.org); const g = G[body.ing], qty = num(body.qty, 0, 1e6);
  if (!g || !(qty > 0)) fail(400, "fields");
  const reason = ["r_spoil", "r_drop", "r_expired", "r_staff", "r_other"].includes(body.reason) ? body.reason : "r_other";
  const now = Date.now(), w = { id: "w" + rid(5), date: new Date(now).toISOString().slice(0, 10), ing: body.ing, qty, reason, cost: r2(effCost(g) * qty) };
  await env.DB.batch([
    env.DB.prepare("INSERT INTO ent(org,type,id,json,updated) VALUES(?,?,?,?,?)").bind(u.org, "waste", w.id, JSON.stringify(w), now),
    env.DB.prepare("UPDATE ent SET json = json_set(json, '$.stock', round(json_extract(json,'$.stock') - ?1, 3)), updated = ?2 WHERE org = ?3 AND type = 'ing' AND id = ?4").bind(qty, now, u.org, body.ing),
  ]);
  return { changes: { ents: [{ type: "waste", id: w.id, json: w }, ...await entsByIds(env, u.org, "ing", [body.ing])] } };
};
H["POST /stocktake"] = async (req, env, body) => {
  const u = await auth(req, env); need(u, ["owner", "manager"]);
  const { G } = await loadIG(env, u.org), counts = {}, wastes = [], now = Date.now(), date = new Date(now).toISOString().slice(0, 10);
  for (const [id, v] of Object.entries(body.counts || {})) { const g = G[id], q = num(v, 0, 1e7); if (!g || q === null) continue; counts[id] = q; const diff = q - (g.stock || 0); if (diff < 0) wastes.push({ id: "w" + rid(5), date, ing: id, qty: Math.round(-diff * 1000) / 1000, reason: "variance", cost: r2(-diff * (g.cost || 0)) }); }
  if (!Object.keys(counts).length) fail(400, "fields");
  const st = [env.DB.prepare("UPDATE ent SET json = json_set(json, '$.stock', c.v), updated = ?1 FROM (SELECT key AS k, value AS v FROM json_each(?2)) AS c WHERE ent.org = ?3 AND ent.type = 'ing' AND ent.id = c.k").bind(now, JSON.stringify(counts), u.org)];
  if (wastes.length) st.push(env.DB.prepare("INSERT INTO ent(org,type,id,json,updated) SELECT ?1, 'waste', json_extract(value,'$.id'), value, ?2 FROM json_each(?3)").bind(u.org, now, JSON.stringify(wastes)));
  await env.DB.batch(st);
  return { changes: { ents: [...wastes.map(w => ({ type: "waste", id: w.id, json: w })), ...await entsByIds(env, u.org, "ing", Object.keys(counts))] } };
};
H["PUT /cfg"] = async (req, env, body) => {
  const u = await auth(req, env); need(u, ["owner"]);
  const c = body.cfg || {}, cfg = { name: str(c.name, 80) || "Ghostdesk", cur: ["GEL", "EUR", "USD"].includes(c.cur) ? c.cur : "GEL", vat: num(c.vat, 0, 40) ?? 18, target: num(c.target, 5, 80) ?? 33 };
  await env.DB.prepare("UPDATE orgs SET cfg = ?, name = ?, updated = ? WHERE id = ?").bind(JSON.stringify(cfg), cfg.name, Date.now(), u.org).run();
  await log(env, u, "settings", `${cfg.name} · ${cfg.cur} · VAT ${cfg.vat}% · target ${cfg.target}%`);
  return { cfg };
};
H["POST /import"] = async (req, env, body) => {
  const u = await auth(req, env); need(u, ["owner"]);
  const now = Date.now(), ents = [];
  const add = (type, arr) => (Array.isArray(arr) ? arr : []).slice(0, 5000).forEach(j => { if (j && idOk(j.id)) ents.push({ type, id: j.id, json: clean(type, j) }); });
  add("cat", body.cats); add("ing", body.ings); add("item", body.items); add("purchase", body.purchases); add("waste", body.wastes); add("expense", body.expenses);
  if (JSON.stringify(ents).length > 4e6) fail(413, "too_big");
  const st = [env.DB.prepare("DELETE FROM ent WHERE org = ?").bind(u.org), env.DB.prepare("DELETE FROM orders WHERE org = ?").bind(u.org)];
  if (ents.length) st.push(env.DB.prepare("INSERT INTO ent(org,type,id,json,updated) SELECT ?1, json_extract(value,'$.type'), json_extract(value,'$.id'), json(json_extract(value,'$.json')), ?2 FROM json_each(?3)").bind(u.org, now, JSON.stringify(ents)));
  if (body.cfg) { const c = body.cfg; st.push(env.DB.prepare("UPDATE orgs SET cfg = ?, name = ?, counter = ?, updated = ? WHERE id = ?").bind(JSON.stringify({ name: str(c.name, 80) || "Ghostdesk", cur: ["GEL", "EUR", "USD"].includes(c.cur) ? c.cur : "GEL", vat: num(c.vat, 0, 40) ?? 18, target: num(c.target, 5, 80) ?? 33 }), str(c.name, 80) || "Ghostdesk", Math.max(1001, num(body.counter, 1001) || 1001), now, u.org)); }
  await env.DB.batch(st);
  await log(env, u, "import", `${ents.length} records`);
  return { ok: true, ents: ents.length };
};
H["POST /import/orders"] = async (req, env, body) => {
  const u = await auth(req, env); need(u, ["owner"]);
  const list = (Array.isArray(body.orders) ? body.orders : []).slice(0, 3000).map(cleanOrder).filter(Boolean);
  if (!list.length) return { ok: true, n: 0 };
  const now = Date.now(), max = Math.max(...list.map(o => o.id));
  await env.DB.batch([
    env.DB.prepare("INSERT OR REPLACE INTO orders(org,id,t,json,created) SELECT ?1, json_extract(value,'$.id'), json_extract(value,'$.t'), value, ?2 FROM json_each(?3)").bind(u.org, now, JSON.stringify(list)),
    env.DB.prepare("UPDATE orgs SET counter = max(counter, ?) WHERE id = ?").bind(max + 1, u.org),
  ]);
  return { ok: true, n: list.length };
};
H["GET /users"] = async (req, env) => {
  const u = await auth(req, env); need(u, ["owner"]);
  const { results } = await env.DB.prepare("SELECT id,email,name,role,active,created FROM users WHERE org = ? ORDER BY created").bind(u.org).all();
  return { users: results };
};
H["POST /users"] = async (req, env, body) => {
  const u = await auth(req, env); need(u, ["owner"]);
  const email = str(body.email, 160).toLowerCase(), name = str(body.name, 80), role = ROLES.includes(body.role) && body.role !== "owner" ? body.role : "cashier";
  if (!emailOk(email) || !name) fail(400, "fields");
  const n = await env.DB.prepare("SELECT count(*) AS n FROM users WHERE org = ?").bind(u.org).first(); if (n.n >= 50) fail(400, "limit");
  if (await env.DB.prepare("SELECT 1 FROM users WHERE email = ?").bind(email).first()) fail(409, "email_taken");
  const id = "u" + rid(8);
  await env.DB.prepare("INSERT INTO users(id,org,email,name,role,hash,salt,created) VALUES(?,?,?,?,?,'','',?)").bind(id, u.org, email, name, role, Date.now()).run();
  await log(env, u, "user_add", `${name} · ${role}`);
  return { user: { id, email, name, role, active: 1 } };
};
H["PATCH /users"] = async (req, env, body, url, [id]) => {
  const u = await auth(req, env); need(u, ["owner"]); if (id === u.id) fail(400, "self");
  const t = await env.DB.prepare("SELECT id,name FROM users WHERE id = ? AND org = ?").bind(id, u.org).first(); if (!t) fail(404, "user");
  const st = [];
  if (body.role && ["manager", "cashier"].includes(body.role)) st.push(env.DB.prepare("UPDATE users SET role = ? WHERE id = ?").bind(body.role, id));
  if (body.active === 0 || body.active === 1) { st.push(env.DB.prepare("UPDATE users SET active = ? WHERE id = ?").bind(body.active, id)); if (!body.active) st.push(env.DB.prepare("DELETE FROM sessions WHERE uid = ?").bind(id)); }
  if (st.length) { await env.DB.batch(st); await log(env, u, "user_edit", `${t.name} · ${body.role || ""}${body.active === 0 ? " off" : body.active === 1 ? " on" : ""}`); }
  return { ok: true };
};
H["DELETE /users"] = async (req, env, body, url, [id]) => {
  const u = await auth(req, env); need(u, ["owner"]); if (id === u.id) fail(400, "self");
  const t = await env.DB.prepare("SELECT name FROM users WHERE id = ? AND org = ?").bind(id, u.org).first(); if (!t) fail(404, "user");
  await env.DB.batch([env.DB.prepare("DELETE FROM sessions WHERE uid = ?").bind(id), env.DB.prepare("DELETE FROM users WHERE id = ? AND org = ?").bind(id, u.org)]);
  await log(env, u, "user_del", t.name);
  return { ok: true };
};

/* ---------- router ---------- */
function cors(req, env) {
  const o = req.headers.get("Origin") || "", ok = env.ORIGINS.split(",").includes(o);
  return { "Access-Control-Allow-Origin": ok ? o : "https://midnightghost.shop", "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS", "Access-Control-Allow-Headers": "Authorization,Content-Type", "Access-Control-Max-Age": "86400", "Vary": "Origin" };
}
export default {
  async fetch(req, env) {
    const c = cors(req, env);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: c });
    if (["POST", "PUT", "PATCH"].includes(req.method) && !(req.headers.get("Content-Type") || "").startsWith("application/json")) return new Response(JSON.stringify({ error: "bad_json" }), { status: 415, headers: { ...c, "Content-Type": "application/json" } });
    const url = new URL(req.url);
    const parts = url.pathname.replace(/^\/+|\/+$/g, "").split("/");
    let key = `${req.method} /${parts.join("/")}`, params = [];
    if (!H[key]) { for (let n = parts.length - 1; n >= 1; n--) { const k = `${req.method} /${parts.slice(0, n).join("/")}`; if (H[k]) { key = k; params = parts.slice(n); break; } } }
    const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { ...c, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'" } });
    if (!H[key]) return json({ error: "not_found" }, 404);
    try {
      let body = {};
      if (["POST", "PUT", "PATCH"].includes(req.method)) { const txt = await req.text(); if (txt.length > 6e6) fail(413, "too_big"); body = txt ? JSON.parse(txt) : {}; }
      return json(await H[key](req, env, body, url, params));
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.code }, e.status);
      if (e instanceof SyntaxError) return json({ error: "bad_json" }, 400);
      console.error(e && e.stack || e);
      return json({ error: "server" }, 500);
    }
  },
};
