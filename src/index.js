// Ghostdesk API — Cloudflare Worker + D1.
// Accounts (owner / manager / cashier) that sign in with an emailed one-time code, one restaurant per owner, server-side stock and cost logic.
const DAY = 864e5;
const ROLES = ["owner", "manager", "cashier"];
const TYPES = { item: ["owner", "manager"], ing: ["owner", "manager"], cat: ["owner", "manager"], expense: ["owner"], hook: ["owner"], zone: ["owner", "manager"], courier: ["owner", "manager"], cust: ["owner", "manager", "cashier"] };
const CASHIER_TYPES = ["item", "ing", "cat", "zone", "courier", "cust"];
const MANAGER_HIDDEN = ["expense", "log", "hook"];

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
  const u = await env.DB.prepare("SELECT u.id,u.org,u.email,u.name,u.role,u.active,s.exp,json_extract(p.json,'$.status') AS ost FROM sessions s JOIN users u ON u.id = s.uid LEFT JOIN ent p ON p.org = '_sys' AND p.type = 'plan' AND p.id = u.org AND p.deleted = 0 WHERE s.tok = ?").bind(await sha(tok)).first();
  if (!u || !u.active || u.exp < Date.now()) fail(401, "auth");
  if (u.ost === "suspended" && !isSuper(env, u)) fail(403, "suspended");
  u.tokHash = await sha(tok);
  return u;
}
const need = (u, roles) => { if (!roles.includes(u.role)) fail(403, "forbidden"); };
const pubUser = u => ({ id: u.id, email: u.email, name: u.name, role: u.role });
const SYS = "_sys";
const isSuper = (env, u) => !!u && !!u.email && String(env.SUPERADMINS || "").toLowerCase().split(",").map(x => x.trim()).filter(Boolean).includes(u.email);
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
    case "item": return { id, cat: idOk(j.cat) ? j.cat : "", em: "", name: names(j.name), price: num(j.price, 0, 1e6) ?? 0, pack: num(j.pack, 0, 1e4) ?? 0, active: j.active !== false, bc: typeof j.bc === "string" && /^[\w.-]{4,32}$/.test(j.bc.trim()) ? j.bc.trim() : "",
      recipe: (Array.isArray(j.recipe) ? j.recipe : []).slice(0, 60).map(l => l && idOk(l.item) ? { item: l.item, qty: num(l.qty, 0, 1e5) ?? 0 } : l && idOk(l.ing) ? { ing: l.ing, qty: num(l.qty, 0, 1e5) ?? 0 } : null).filter(Boolean) };
    case "cat": return { id, em: "", name: names(j.name) };
    case "zone": return { id, name: str(j.name, 60), fee: num(j.fee, 0, 1000) ?? 0, min: num(j.min, 0, 10000) ?? 0, eta: num(j.eta, 5, 240) ?? 30, active: j.active !== false };
    case "courier": return { id, name: str(j.name, 60), phone: phoneOk(j.phone) ? j.phone.trim() : "", active: j.active !== false };
    case "cust": return { id, name: str(j.name, 80), phone: phoneOk(j.phone) ? j.phone.trim() : "", addr: str(j.addr, 200), note: str(j.note, 160), zone: idOk(j.zone) ? j.zone : "", n: num(j.n, 0, 1e6) ?? 0, last: num(j.last, 0, 1e14) ?? 0 };
    case "hook": { const url = str(j.url, 400); if (!/^https:\/\/[^\s/$.?#].[^\s]*$/i.test(url)) fail(400, "url");
      return { id, url, name: str(j.name, 60), events: (Array.isArray(j.events) ? j.events : []).filter(e => HOOK_EVENTS.includes(e)), active: j.active !== false, secret: /^[a-f0-9]{32}$/.test(j.secret) ? j.secret : rid(16) }; }
    case "expense": return { id, name: str(j.name, 80), cat: EXP_CATS.includes(j.cat) ? j.cat : "e_other", amount: num(j.amount, 0, 1e9) ?? 0, period: j.period === "once" ? "once" : "monthly", date: DATE.test(j.date) ? j.date : new Date().toISOString().slice(0, 10) };
    case "purchase": return { id, date: DATE.test(j.date) ? j.date : new Date().toISOString().slice(0, 10), sup: str(j.sup, 80), inv: str(j.inv, 60),
      lines: (Array.isArray(j.lines) ? j.lines : []).slice(0, 80).map(l => l && idOk(l.ing) ? { ing: l.ing, qty: num(l.qty, 0, 1e6) ?? 0, total: num(l.total, 0, 1e9) ?? 0 } : null).filter(Boolean) };
    case "waste": return { id, date: DATE.test(j.date) ? j.date : new Date().toISOString().slice(0, 10), ing: idOk(j.ing) ? j.ing : "", qty: num(j.qty, 0, 1e6) ?? 0, reason: REASONS.includes(j.reason) ? j.reason : "r_other", cost: num(j.cost, 0, 1e9) ?? 0 };
  }
  fail(400, "type");
}
const CHANNELS = ["direct", "web", "ubereats", "deliveroo", "wolt", "glovo", "bolt"], DST = ["wait", "out", "done"];
const phoneOk = v => typeof v === "string" && /^[+\d][\d\s().-]{5,24}$/.test(v.trim());
const OTYPES = ["here", "away", "deliv"], OST = ["new", "prep", "ready", "done"], HOOK_EVENTS = ["order", "refund", "low_stock", "support"];
function cleanOrder(o) {
  if (!o || typeof o !== "object" || !Number.isInteger(o.id) || !Number.isFinite(o.t) || !Array.isArray(o.lines)) return null;
  const lines = o.lines.slice(0, 60).filter(l => Array.isArray(l) && idOk(l[0])).map(([id, q, p, c]) => [id, num(q, 0, 999) ?? 0, num(p, 0, 1e6) ?? 0, num(c, 0, 1e6) ?? 0]);
  const x = { id: o.id, t: Math.round(o.t), pay: o.pay === "cash" ? "cash" : "card", disc: num(o.disc, 0, 50) ?? 0, lines, by: str(o.by, 80), type: OTYPES.includes(o.type) ? o.type : "here", st: "done" };
  if (o.void && typeof o.void === "object") x.void = { by: str(o.void.by, 80), t: num(o.void.t, 0, 1e14) ?? 0, reason: str(o.void.reason, 120) };
  if (x.type === "deliv" && o.dl && typeof o.dl === "object") { x.dl = cleanDl(o.dl); x.ds = DST.includes(o.ds) ? o.ds : "done"; }
  return x;
}
function cleanDl(d) {
  const ch = CHANNELS.includes(d.ch) ? d.ch : "direct";
  return { ch, name: str(d.name, 80), phone: phoneOk(d.phone) ? d.phone.trim() : "", addr: str(d.addr, 200), note: str(d.note, 160), zone: idOk(d.zone) ? d.zone : "", fee: num(d.fee, 0, 1000) ?? 0, com: num(d.com, 0, 60) ?? 0, cod: d.cod === true, ref: str(d.ref, 40), eta: num(d.eta, 0, 240) ?? 0, cr: idOk(d.cr) ? d.cr : "", tout: num(d.tout, 0, 1e14) ?? 0, tdone: num(d.tdone, 0, 1e14) ?? 0 };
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
  const pl = await env.DB.prepare("SELECT json_extract(json,'$.status') AS st FROM ent WHERE org = '_sys' AND type = 'plan' AND id = ? AND deleted = 0").bind(u.org).first();
  if (pl && pl.st === "suspended" && !isSuper(env, u)) fail(403, "suspended");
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
  const anns = (await env.DB.prepare("SELECT json FROM ent WHERE org = '_sys' AND type = 'ann' AND deleted = 0").all()).results.map(r => JSON.parse(r.json)).filter(a => a.active);
  return { now, user: { ...pubUser(u), super: isSuper(env, u) }, anns, cfg: o.cfg, counter: o.counter, ents: ents.results.filter(r => visible(u, r.type)).map(r => ({ type: r.type, id: r.id, json: JSON.parse(r.json) })), orders: orders.results.map(r => JSON.parse(r.json)) };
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

H["POST /orders"] = async (req, env, body, url, params, ctx) => {
  const u = await auth(req, env);
  const pay = body.pay === "cash" ? "cash" : body.pay === "card" ? "card" : fail(400, "pay");
  const disc = num(body.disc, 0, u.role === "cashier" ? 15 : 50) ?? 0;
  if (!Array.isArray(body.lines) || !body.lines.length || body.lines.length > 60 || !body.lines.every(l => Array.isArray(l) && idOk(l[0]))) fail(400, "lines");
  const type = OTYPES.includes(body.type) ? body.type : "here", table = str(body.table, 12), note = str(body.note, 160);
  let dl = null;
  if (type === "deliv") {
    const d = body.dl && typeof body.dl === "object" ? body.dl : {}, ch = CHANNELS.includes(d.ch) ? d.ch : "direct", own = ch === "direct" || ch === "web";
    dl = cleanDl({ ...d, ch, cr: "", tout: 0, tdone: 0 });
    if (own) {
      if (!dl.phone || !dl.addr) fail(400, "delivery");
      const z = dl.zone ? await env.DB.prepare("SELECT json FROM ent WHERE org = ? AND type = 'zone' AND id = ? AND deleted = 0").bind(u.org, dl.zone).first() : null;
      if (z) { const zj = JSON.parse(z.json); dl.fee = zj.fee; dl.eta = zj.eta; } else dl.zone = "";
      dl.com = 0;
    } else { const oc = await orgOf(env, u.org); dl.fee = 0; dl.cod = false; dl.com = num(oc.cfg.com?.[ch], 0, 60) ?? 0; dl.phone = ""; dl.addr = ""; }
  }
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
  const order = { id: c.n, t, pay, disc, lines, by: u.name, type, st: "new", ...(dl ? { dl, ds: "wait" } : {}), ...(table && !dl ? { table } : {}), ...(note ? { note } : {}), ...(cid ? { cid } : {}), ...(t < now - 60e3 ? { offline: 1 } : {}) };
  try { await env.DB.batch([
    env.DB.prepare("INSERT INTO orders(org,id,t,json,created,cid) VALUES(?,?,?,?,?,?)").bind(u.org, order.id, t, JSON.stringify(order), now, cid),
    env.DB.prepare("UPDATE ent SET json = json_set(json, '$.stock', round(json_extract(json, '$.stock') - d.v, 3)), updated = ?1 FROM (SELECT key AS k, value AS v FROM json_each(?2)) AS d WHERE ent.org = ?3 AND ent.type = 'ing' AND ent.id = d.k").bind(now, JSON.stringify(dec), u.org),
  ]); } catch (e) {
    if (cid && /UNIQUE/i.test(String(e && e.message))) { const ex = await env.DB.prepare("SELECT json FROM orders WHERE org = ? AND cid = ?").bind(u.org, cid).first(); if (ex) { const o = JSON.parse(ex.json); return { order: o, dup: true, changes: { ents: [], orders: [o] } }; } }
    throw e;
  }
  const after = await entsByIds(env, u.org, "ing", Object.keys(dec)), custs = [];
  if (dl && dl.phone) {
    const cid2 = "c" + (await sha(u.org + ":" + dl.phone.replace(/\D/g, ""))).slice(0, 16), old = await env.DB.prepare("SELECT json FROM ent WHERE org = ? AND type = 'cust' AND id = ?").bind(u.org, cid2).first();
    const cj = { id: cid2, name: dl.name, phone: dl.phone, addr: dl.addr, note: dl.note, zone: dl.zone, n: (old ? JSON.parse(old.json).n || 0 : 0) + 1, last: now };
    await env.DB.prepare("INSERT INTO ent(org,type,id,json,updated,deleted) VALUES(?1,'cust',?2,?3,?4,0) ON CONFLICT(org,type,id) DO UPDATE SET json = excluded.json, updated = excluded.updated, deleted = 0").bind(u.org, cid2, JSON.stringify(cj), now).run();
    custs.push({ type: "cust", id: cid2, json: cj });
  }
  const total = r2(lines.reduce((a, l) => a + l[1] * l[2], 0) * (1 - disc / 100) + (dl ? dl.fee : 0));
  fire(env, ctx, u.org, "order", { id: order.id, total, pay, type, table: table || undefined, items: lines.map(l => ({ id: l[0], name: I[l[0]]?.name?.en, qty: l[1] })), by: u.name }, `New order #${order.id} · ${total} · ${lines.map(l => `${l[1]}× ${I[l[0]]?.name?.en || l[0]}`).join(", ")}`);
  const crossed = after.filter(e => { const old = G[e.id]; return old && old.stock >= old.min && e.json.stock < e.json.min; });
  if (crossed.length) fire(env, ctx, u.org, "low_stock", { items: crossed.map(e => ({ id: e.id, name: e.json.name.en, stock: e.json.stock, min: e.json.min, unit: e.json.unit })) }, `Low stock: ${crossed.map(e => `${e.json.name.en} ${e.json.stock} ${e.json.unit}`).join(", ")}`);
  return { order, changes: { ents: [...after, ...custs], orders: [order] }, counter: c.n + 1 };
};

// kitchen status: new -> prep -> ready -> done. "created" doubles as the change marker that /changes reads.
H["POST /orders/status"] = async (req, env, body, url, [id]) => {
  const u = await auth(req, env), st = OST.includes(body.st) ? body.st : fail(400, "fields"), n = Number(id);
  if (!Number.isInteger(n)) fail(400, "id");
  const row = await env.DB.prepare("UPDATE orders SET json = json_set(json, '$.st', ?1), created = ?2 WHERE org = ?3 AND id = ?4 RETURNING json").bind(st, Date.now(), u.org, n).first();
  if (!row) fail(404, "order");
  const o = JSON.parse(row.json); return { changes: { ents: [], orders: [o] } };
};
// delivery dispatch: assign a courier, send out, mark delivered (any role)
H["POST /orders/deliv"] = async (req, env, body, url, [id], ctx) => {
  const u = await auth(req, env), n = Number(id); if (!Number.isInteger(n)) fail(400, "id");
  const row = await env.DB.prepare("SELECT json FROM orders WHERE org = ? AND id = ?").bind(u.org, n).first(); if (!row) fail(404, "order");
  const o = JSON.parse(row.json); if (o.type !== "deliv" || !o.dl) fail(400, "delivery"); if (o.void) fail(409, "already");
  const now = Date.now();
  if (body.cr !== undefined) { if (body.cr && !(await env.DB.prepare("SELECT 1 FROM ent WHERE org = ? AND type = 'courier' AND id = ? AND deleted = 0").bind(u.org, String(body.cr)).first())) fail(400, "courier"); o.dl.cr = body.cr ? String(body.cr) : ""; }
  if (body.ds !== undefined) { if (!DST.includes(body.ds)) fail(400, "fields"); o.ds = body.ds; if (body.ds === "out") { o.dl.tout = now; if (o.st !== "done") o.st = "done"; } if (body.ds === "done") { o.dl.tdone = now; o.st = "done"; } if (body.ds === "wait") { o.dl.tout = 0; o.dl.tdone = 0; } }
  await env.DB.prepare("UPDATE orders SET json = ?1, created = ?2 WHERE org = ?3 AND id = ?4").bind(JSON.stringify(o), now, u.org, n).run();
  if (body.ds === "out" || body.ds === "done") fire(env, ctx, u.org, "order", { id: n, delivery: body.ds }, `Delivery #${n} · ${body.ds === "out" ? "out for delivery" : "delivered"}`);
  return { changes: { ents: [], orders: [o] } };
};

// void / refund: owner or manager, with a reason; ingredients go back to stock; the sale stays in history, marked void
H["POST /orders/void"] = async (req, env, body, url, [id], ctx) => {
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
  fire(env, ctx, u.org, "refund", { id: n, total, reason, by: u.name }, `Refund #${n} · ${total} · ${reason} (${u.name})`);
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
  const c = body.cfg || {}, cfg = { name: str(c.name, 80) || "Ghostdesk", cur: ["GEL", "EUR", "USD"].includes(c.cur) ? c.cur : "GEL", vat: num(c.vat, 0, 40) ?? 18, target: num(c.target, 5, 80) ?? 33, digest: c.digest === true, lang: ["en", "fr", "ka"].includes(c.lang) ? c.lang : "en",
    com: Object.fromEntries(CHANNELS.filter(k => k !== "direct" && k !== "web").map(k => [k, num(c.com?.[k], 0, 60) ?? 0])) };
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

/* ---------- webhooks ---------- */
// Slack and Discord incoming-webhook URLs get a readable message; any other https URL gets signed JSON (X-Ghostdesk-Signature: HMAC-SHA256 of the body).
async function hmac(secret, msg) { const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]); return hex(await crypto.subtle.sign("HMAC", k, enc.encode(msg))); }
async function deliver(h, event, data, text, orgName) {
  const host = new URL(h.url).hostname, msg = `${orgName} · ${text}`;
  const payload = host === "hooks.slack.com" ? { text: msg } : /(^|\.)discord(app)?\.com$/.test(host) ? { content: msg.slice(0, 1900) } : { event, org: orgName, t: Date.now(), data };
  const b = JSON.stringify(payload);
  try { const r = await fetch(h.url, { method: "POST", headers: { "Content-Type": "application/json", "User-Agent": "Ghostdesk-Webhooks/1", "X-Ghostdesk-Event": event, "X-Ghostdesk-Signature": await hmac(h.secret, b) }, body: b, signal: AbortSignal.timeout(5000) }); return r.status; }
  catch (e) { console.error("hook", h.id, e && e.message); return 0; }
}
function fire(env, ctx, org, event, data, text) {
  if (!ctx) return;
  ctx.waitUntil((async () => {
    const { results } = await env.DB.prepare("SELECT json FROM ent WHERE org = ? AND type = 'hook' AND deleted = 0").bind(org).all();
    const hooks = results.map(r => JSON.parse(r.json)).filter(h => h.active && h.events.includes(event)); if (!hooks.length) return;
    const o = await env.DB.prepare("SELECT name FROM orgs WHERE id = ?").bind(org).first();
    await Promise.all(hooks.map(h => deliver(h, event, data, text, o?.name || "Ghostdesk")));
  })());
}
H["POST /hooks/test"] = async (req, env, body, url, [id]) => {
  const u = await auth(req, env); need(u, ["owner"]);
  const r = await env.DB.prepare("SELECT json FROM ent WHERE org = ? AND type = 'hook' AND id = ? AND deleted = 0").bind(u.org, id).first(); if (!r) fail(404, "hook");
  await limit(env, "hooktest:" + u.org, 20, 3600e3);
  const o = await orgOf(env, u.org), status = await deliver(JSON.parse(r.json), "test", { ok: true }, "Test message from Ghostdesk ✓", o.name);
  return { status };
};

/* ---------- support (restaurant side) ---------- */
H["GET /support"] = async (req, env) => {
  const u = await auth(req, env); need(u, ["owner", "manager"]);
  const { results } = await env.DB.prepare("SELECT json FROM ent WHERE org = '_sys' AND type = 'ticket' AND deleted = 0 AND json_extract(json,'$.org') = ? ORDER BY updated DESC LIMIT 50").bind(u.org).all();
  return { tickets: results.map(r => JSON.parse(r.json)) };
};
H["POST /support"] = async (req, env, body) => {
  const u = await auth(req, env); need(u, ["owner", "manager"]);
  const subject = str(body.subject, 120), text = str(body.body, 3000); if (!subject || !text) fail(400, "fields");
  await limit(env, "ticket:" + u.org, 10, DAY);
  const o = await orgOf(env, u.org), now = Date.now();
  const tk = { id: "t" + rid(6), org: u.org, orgName: o.name, by: u.name, email: u.email, subject, status: "open", t: now, msgs: [{ by: u.name, admin: false, body: text, t: now }] };
  await env.DB.prepare("INSERT INTO ent(org,type,id,json,updated) VALUES(?,?,?,?,?)").bind(SYS, "ticket", tk.id, JSON.stringify(tk), now).run();
  return { ticket: tk };
};
H["POST /support/reply"] = async (req, env, body, url, [id]) => {
  const u = await auth(req, env); need(u, ["owner", "manager"]); const text = str(body.body, 3000); if (!text) fail(400, "fields");
  const r = await env.DB.prepare("SELECT json FROM ent WHERE org = '_sys' AND type = 'ticket' AND id = ? AND deleted = 0").bind(id).first(); if (!r) fail(404, "ticket");
  const tk = JSON.parse(r.json); if (tk.org !== u.org) fail(404, "ticket");
  const now = Date.now(); tk.msgs = [...tk.msgs, { by: u.name, admin: false, body: text, t: now }].slice(-60); tk.status = "open";
  await env.DB.prepare("UPDATE ent SET json = ?, updated = ? WHERE org = '_sys' AND type = 'ticket' AND id = ?").bind(JSON.stringify(tk), now, id).run();
  return { ticket: tk };
};

/* ---------- platform (super admin) ---------- */
// Super admins are listed in the SUPERADMINS secret (comma-separated emails); nobody can grant it from the app.
async function sup(req, env) { const u = await auth(req, env); if (!isSuper(env, u)) fail(403, "forbidden"); return u; }
async function alog(env, u, act, d) { const now = Date.now(), e = { id: "a" + rid(6), t: now, by: u.email, act: str(act, 40), d: str(d, 240) }; await env.DB.prepare("INSERT INTO ent(org,type,id,json,updated) VALUES(?,?,?,?,?)").bind(SYS, "alog", e.id, JSON.stringify(e), now).run(); }
const PLANS = ["trial", "starter", "pro", "custom"], PSTATUS = ["trial", "active", "overdue", "suspended"];
function cleanSys(type, j) {
  if (!j || typeof j !== "object") fail(400, "bad_json");
  const date = v => DATE.test(v) ? v : "";
  if (type === "plan") return { plan: PLANS.includes(j.plan) ? j.plan : "trial", price: num(j.price, 0, 1e6) ?? 0, cur: ["EUR", "USD", "GEL"].includes(j.cur) ? j.cur : "EUR", status: PSTATUS.includes(j.status) ? j.status : "trial", due: date(j.due), note: str(j.note, 300), paid: (Array.isArray(j.paid) ? j.paid : []).slice(-36).map(p => ({ t: num(p.t, 0, 1e14) ?? 0, amount: num(p.amount, 0, 1e6) ?? 0 })) };
  if (type === "ann") return { title: str(j.title, 120), body: str(j.body, 600), level: ["info", "warn", "ok"].includes(j.level) ? j.level : "info", active: j.active !== false, t: num(j.t, 0, 1e14) || Date.now() };
  if (type === "task") return { title: str(j.title, 160), done: j.done === true, due: date(j.due), t: num(j.t, 0, 1e14) || Date.now() };
  fail(400, "type");
}
H["GET /admin/state"] = async (req, env) => {
  const u = await sup(req, env), now = Date.now(), d30 = now - 30 * DAY;
  const q = (sql, ...b) => env.DB.prepare(sql).bind(...b).all().then(r => r.results);
  const [orgs, users, sessions, agg, last, daily, sys, counts] = await Promise.all([
    q("SELECT id,name,cfg,created FROM orgs ORDER BY created DESC"),
    q("SELECT id,org,email,name,role,active,created FROM users ORDER BY created DESC"),
    q("SELECT uid, count(*) AS n, max(exp) AS last FROM sessions WHERE exp > ? GROUP BY uid", now),
    q(`SELECT o.org, count(DISTINCT o.id) AS n, sum(CASE WHEN json_extract(o.json,'$.void') IS NULL THEN json_extract(l.value,'$[1]') * json_extract(l.value,'$[2]') * (1 - coalesce(json_extract(o.json,'$.disc'),0) / 100.0) ELSE 0 END) AS rev,
       count(DISTINCT CASE WHEN json_extract(o.json,'$.void') IS NOT NULL THEN o.id END) AS refunds FROM orders o, json_each(o.json,'$.lines') l WHERE o.t > ? GROUP BY o.org`, d30),
    q("SELECT org, max(created) AS last, max(t) AS lastT FROM orders GROUP BY org"),
    q(`SELECT date(o.t / 1000, 'unixepoch') AS d, count(*) AS n FROM orders o WHERE o.t > ? AND json_extract(o.json,'$.void') IS NULL GROUP BY 1 ORDER BY 1`, d30),
    q("SELECT type,id,json FROM ent WHERE org = '_sys' AND deleted = 0"),
    q("SELECT (SELECT count(*) FROM orgs) AS orgs, (SELECT count(*) FROM users) AS users, (SELECT count(*) FROM sessions WHERE exp > ?) AS sessions, (SELECT count(*) FROM orders) AS orders, (SELECT count(*) FROM ent) AS ents, (SELECT count(*) FROM codes) AS codes, (SELECT count(*) FROM hits) AS hits", now),
  ]);
  const A = Object.fromEntries(agg.map(r => [r.org, r])), Lt = Object.fromEntries(last.map(r => [r.org, r])), Sx = Object.fromEntries(sessions.map(r => [r.uid, r]));
  const by = t => sys.filter(r => r.type === t).map(r => ({ id: r.id, ...JSON.parse(r.json) }));
  const plans = Object.fromEntries(by("plan").map(p => [p.id, p]));
  return {
    now, me: u.email, supers: String(env.SUPERADMINS || "").split(",").map(x => x.trim()).filter(Boolean),
    orgs: orgs.map(o => { const c = JSON.parse(o.cfg), own = users.find(x => x.org === o.id && x.role === "owner");
      return { id: o.id, name: o.name, cur: c.cur, vat: c.vat, created: o.created, owner: own ? { name: own.name, email: own.email } : null, users: users.filter(x => x.org === o.id).length,
        orders30: A[o.id]?.n || 0, rev30: r2(A[o.id]?.rev || 0), refunds30: A[o.id]?.refunds || 0, last: Lt[o.id]?.lastT || 0, plan: plans[o.id] || null }; }),
    users: users.map(x => ({ ...x, sessions: Sx[x.id]?.n || 0, super: isSuper(env, x) })),
    daily, tickets: by("ticket").sort((a, b) => b.t - a.t), anns: by("ann").sort((a, b) => b.t - a.t), tasks: by("task").sort((a, b) => a.done - b.done || b.t - a.t), alog: by("alog").sort((a, b) => b.t - a.t).slice(0, 200),
    counts: counts[0], integrations: { resend: !!env.RESEND_KEY, email: !!env.EMAIL, d1: true, supers: !!env.SUPERADMINS, cron: true },
  };
};
H["PUT /admin/plan"] = async (req, env, body, url, [org]) => {
  const u = await sup(req, env); const o = await env.DB.prepare("SELECT name FROM orgs WHERE id = ?").bind(org).first(); if (!o) fail(404, "org");
  const p = cleanSys("plan", body.json || {}), now = Date.now();
  await env.DB.prepare("INSERT INTO ent(org,type,id,json,updated,deleted) VALUES(?1,'plan',?2,?3,?4,0) ON CONFLICT(org,type,id) DO UPDATE SET json = excluded.json, updated = excluded.updated, deleted = 0").bind(SYS, org, JSON.stringify(p), now).run();
  const supers = String(env.SUPERADMINS || "").toLowerCase().split(",").map(x => x.trim()).filter(Boolean);
  if (p.status === "suspended") await env.DB.prepare("DELETE FROM sessions WHERE uid IN (SELECT id FROM users WHERE org = ?1 AND email NOT IN (SELECT value FROM json_each(?2)))").bind(org, JSON.stringify(supers)).run();
  await alog(env, u, "plan", `${o.name} · ${p.plan} · ${p.price} ${p.cur} · ${p.status}${p.due ? " · due " + p.due : ""}`);
  return { plan: { id: org, ...p } };
};
for (const t of ["ann", "task"]) {
  H[`PUT /admin/${t}`] = async (req, env, body, url, [id]) => {
    const u = await sup(req, env); if (!ID.test(id || "")) fail(400, "id"); const j = cleanSys(t, body.json || {}), now = Date.now();
    await env.DB.prepare("INSERT INTO ent(org,type,id,json,updated,deleted) VALUES(?1,?2,?3,?4,?5,0) ON CONFLICT(org,type,id) DO UPDATE SET json = excluded.json, updated = excluded.updated, deleted = 0").bind(SYS, t, id, JSON.stringify(j), now).run();
    if (t === "ann") await alog(env, u, "ann", `${j.title} · ${j.active ? "on" : "off"}`);
    return { [t]: { id, ...j } };
  };
  H[`DELETE /admin/${t}`] = async (req, env, body, url, [id]) => {
    const u = await sup(req, env); await env.DB.prepare("UPDATE ent SET deleted = 1, updated = ? WHERE org = '_sys' AND type = ? AND id = ?").bind(Date.now(), t, id).run();
    if (t === "ann") await alog(env, u, "ann_del", id); return { ok: true };
  };
}
H["POST /admin/ticket"] = async (req, env, body, url, [id]) => {
  const u = await sup(req, env); const r = await env.DB.prepare("SELECT json FROM ent WHERE org = '_sys' AND type = 'ticket' AND id = ? AND deleted = 0").bind(id).first(); if (!r) fail(404, "ticket");
  const tk = JSON.parse(r.json), now = Date.now(), text = str(body.body, 3000);
  if (text) tk.msgs = [...tk.msgs, { by: "Ghostdesk support", admin: true, body: text, t: now }].slice(-60);
  tk.status = ["open", "answered", "closed"].includes(body.status) ? body.status : text ? "answered" : tk.status;
  await env.DB.prepare("UPDATE ent SET json = ?, updated = ? WHERE org = '_sys' AND type = 'ticket' AND id = ?").bind(JSON.stringify(tk), now, id).run();
  await alog(env, u, "ticket", `${tk.orgName} · ${tk.subject} · ${tk.status}`);
  return { ticket: { id, ...tk } };
};
// super admin: accounts across all restaurants (create, edit, move, delete)
const userMail = (lang, name, org, by) => {
  const m = {
    en: { s: `You have a Ghostdesk account at ${org}`, h: `Hello ${name},`, b: `${by} added you to <b>${org}</b> on Ghostdesk. To sign in, open the link below and enter this email address. We will send you a one-time code; no password is needed.`, o: "Open Ghostdesk" },
    fr: { s: `Votre compte Ghostdesk chez ${org}`, h: `Bonjour ${name},`, b: `${by} vous a ajouté à <b>${org}</b> sur Ghostdesk. Pour vous connecter, ouvrez le lien ci-dessous et saisissez cette adresse e-mail. Vous recevrez un code à usage unique ; aucun mot de passe n'est nécessaire.`, o: "Ouvrir Ghostdesk" },
    ka: { s: `თქვენ გაქვთ Ghostdesk ანგარიში: ${org}`, h: `გამარჯობა, ${name}!`, b: `${by}-მა დაგამატათ <b>${org}</b>-ში Ghostdesk-ზე. შესასვლელად გახსენით ბმული და შეიყვანეთ ეს ელფოსტა. მოგივათ ერთჯერადი კოდი, პაროლი არ გჭირდებათ.`, o: "Ghostdesk-ის გახსნა" } }[lang] || null;
  const x = m || { s: "", h: "", b: "", o: "" }, e = v => String(v).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const body = x.b.replace(org, e(org)).replace(by, e(by));
  return { subject: x.s, text: `${x.h}\n\n${body.replace(/<[^>]+>/g, "")}\n\nhttps://panel.midnightghost.shop/`,
    html: `<div style="font:15px/1.55 'Segoe UI',Arial,sans-serif;color:#1d1b2e;max-width:520px"><p>${e(x.h)}</p><p>${body}</p><p><a href="https://panel.midnightghost.shop/" style="display:inline-block;background:#5b4ce0;color:#fff;text-decoration:none;font-weight:600;padding:11px 18px;border-radius:10px">${x.o}</a></p><p style="color:#77748f;font-size:12px">Ghostdesk · Midnight Ghost Studio</p></div>` };
};
async function lastOwner(env, id, org) {
  const r = await env.DB.prepare("SELECT count(*) AS n FROM users WHERE org = ? AND role = 'owner' AND active = 1 AND id != ?").bind(org, id).first();
  return !r.n;
}
H["POST /admin/user"] = async (req, env, body) => {
  const u = await sup(req, env), now = Date.now();
  const email = str(body.email, 160).toLowerCase().trim(), name = str(body.name, 80).trim(), role = ROLES.includes(body.role) ? body.role : "cashier";
  if (!emailOk(email) || !name) fail(400, "fields");
  if (await env.DB.prepare("SELECT 1 FROM users WHERE email = ?").bind(email).first()) fail(409, "email_taken");
  let org = null, st = [];
  if (body.newOrg && typeof body.newOrg === "object") {
    const n = str(body.newOrg.name, 80).trim(); if (!n) fail(400, "fields");
    const cur = ["EUR", "USD", "GEL"].includes(body.newOrg.cur) ? body.newOrg.cur : "EUR", vat = num(body.newOrg.vat, 0, 40) ?? (cur === "GEL" ? 18 : 10);
    org = { id: "o" + rid(8), name: n }; const cfg = { name: n, cur, vat, target: 33, lang: ["en", "fr", "ka"].includes(body.lang) ? body.lang : "en" };
    st.push(env.DB.prepare("INSERT INTO orgs(id,name,cfg,counter,updated,created) VALUES(?,?,?,1001,?,?)").bind(org.id, n, JSON.stringify(cfg), now, now));
  } else {
    if (!idOk(body.org) || body.org === SYS) fail(400, "org");
    org = await env.DB.prepare("SELECT id,name FROM orgs WHERE id = ?").bind(body.org).first(); if (!org) fail(404, "org");
    const n = await env.DB.prepare("SELECT count(*) AS n FROM users WHERE org = ?").bind(org.id).first(); if (n.n >= 50) fail(400, "limit");
  }
  const id = "u" + rid(8);
  st.push(env.DB.prepare("INSERT INTO users(id,org,email,name,role,hash,salt,created) VALUES(?,?,?,?,?,'','',?)").bind(id, org.id, email, name, role, now));
  await env.DB.batch(st);
  await alog(env, u, "user", `${name} <${email}> · ${role} · ${org.name} · created${body.newOrg ? " (new restaurant)" : ""}`);
  let mailed = false;
  if (body.invite) { try { mailed = !!(await sendMail(env, email, userMail(["en", "fr", "ka"].includes(body.lang) ? body.lang : "en", name, org.name, "Midnight Ghost Studio"))); } catch (_) {} }
  return { user: { id, org: org.id, email, name, role, active: 1, created: now }, org: body.newOrg ? org : null, mailed };
};
H["PATCH /admin/user"] = async (req, env, body, url, [id]) => {
  const u = await sup(req, env);
  const t = await env.DB.prepare("SELECT id,org,name,email,role,active FROM users WHERE id = ?").bind(id).first(); if (!t) fail(404, "user");
  const self = id === u.id, prot = isSuper(env, t), st = [], ch = [];
  const name = body.name !== undefined ? str(body.name, 80).trim() : null;
  if (name !== null && name && name !== t.name) { st.push(env.DB.prepare("UPDATE users SET name = ? WHERE id = ?").bind(name, id)); ch.push("name"); }
  const role = ROLES.includes(body.role) && body.role !== t.role ? body.role : null;
  const org = body.org !== undefined && body.org !== t.org ? body.org : null;
  if ((role || org || body.active === 0) && (self || prot)) fail(400, "protected");
  if (org) { if (!idOk(org) || org === SYS || !(await env.DB.prepare("SELECT 1 FROM orgs WHERE id = ?").bind(org).first())) fail(404, "org"); }
  if ((org || (role && t.role === "owner") || body.active === 0) && t.role === "owner" && t.active && await lastOwner(env, id, t.org)) fail(400, "last_owner");
  if (org) { st.push(env.DB.prepare("UPDATE users SET org = ? WHERE id = ?").bind(org, id), env.DB.prepare("DELETE FROM sessions WHERE uid = ?").bind(id)); ch.push("moved"); }
  if (role) { st.push(env.DB.prepare("UPDATE users SET role = ? WHERE id = ?").bind(role, id)); ch.push(role); }
  if (body.active === 0 || body.active === 1) { st.push(env.DB.prepare("UPDATE users SET active = ? WHERE id = ?").bind(body.active, id)); ch.push(body.active ? "activated" : "deactivated"); }
  if (body.active === 0 || body.logout) { if (!self) st.push(env.DB.prepare("DELETE FROM sessions WHERE uid = ?").bind(id)); ch.push("signed out"); }
  if (st.length) await env.DB.batch(st);
  await alog(env, u, "user", `${t.name} <${t.email}> · ${ch.join(", ") || "no change"}`);
  return { ok: true };
};
H["DELETE /admin/user"] = async (req, env, body, url, [id]) => {
  const u = await sup(req, env); if (id === u.id) fail(400, "protected");
  const t = await env.DB.prepare("SELECT id,org,name,email,role,active FROM users WHERE id = ?").bind(id).first(); if (!t) fail(404, "user");
  if (isSuper(env, t)) fail(400, "protected");
  if (t.role === "owner" && t.active && await lastOwner(env, id, t.org)) {
    const others = await env.DB.prepare("SELECT count(*) AS n FROM users WHERE org = ? AND id != ?").bind(t.org, id).first();
    const orders = await env.DB.prepare("SELECT count(*) AS n FROM orders WHERE org = ?").bind(t.org).first();
    if (others.n || orders.n) fail(400, "last_owner");
  }
  await env.DB.batch([env.DB.prepare("DELETE FROM sessions WHERE uid = ?").bind(id), env.DB.prepare("DELETE FROM users WHERE id = ?").bind(id)]);
  await alog(env, u, "user", `${t.name} <${t.email}> · deleted`);
  return { ok: true };
};
H["GET /admin/export"] = async (req, env, body, url, [org]) => {
  const u = await sup(req, env); if (!org) fail(400, "id");
  const o = await env.DB.prepare("SELECT id,name,cfg,counter,created FROM orgs WHERE id = ?").bind(org).first(); if (!o) fail(404, "org");
  const [ents, orders] = await Promise.all([env.DB.prepare("SELECT type,id,json FROM ent WHERE org = ? AND deleted = 0").bind(org).all(), env.DB.prepare("SELECT json FROM orders WHERE org = ? ORDER BY t").bind(org).all()]);
  await alog(env, u, "export", o.name);
  const S = { v: 1, cfg: JSON.parse(o.cfg), counter: o.counter, cats: [], ings: [], items: [], purchases: [], wastes: [], expenses: [], orders: orders.results.map(r => JSON.parse(r.json)) };
  const map = { cat: "cats", ing: "ings", item: "items", purchase: "purchases", waste: "wastes", expense: "expenses" };
  for (const r of ents.results) if (map[r.type]) S[map[r.type]].push(JSON.parse(r.json));
  return S;
};

/* ---------- health + client error reports ---------- */
H["GET /health"] = async (req, env) => { const t = Date.now(); await env.DB.prepare("SELECT 1").first(); return { ok: true, db_ms: Date.now() - t, version: "v8" }; };
H["POST /client-error"] = async (req, env, body) => {
  const ip = req.headers.get("CF-Connecting-IP") || "?";
  console.error("client-error", JSON.stringify({ ip: ip.slice(0, 7) + "…", msg: str(body.msg, 300), src: str(body.src, 200), line: num(body.line, 0, 1e7), ua: str(req.headers.get("User-Agent"), 160), page: str(body.page, 40) }));
  return { ok: true };
};

/* ---------- daily digest (cron) ---------- */
const DG = {
  en: { s: n => `${n} · yesterday at a glance`, rev: "Revenue", ord: "Orders", fc: "Food cost", ref: "Refunds", low: "Low stock", open: "Open Ghostdesk" },
  fr: { s: n => `${n} · la journée d'hier`, rev: "Chiffre d'affaires", ord: "Commandes", fc: "Coût matière", ref: "Remboursements", low: "Stock bas", open: "Ouvrir Ghostdesk" },
  ka: { s: n => `${n} · გუშინდელი დღე`, rev: "შემოსავალი", ord: "შეკვეთები", fc: "თვითღირებულება", ref: "დაბრუნებები", low: "მარაგი იწურება", open: "Ghostdesk-ის გახსნა" },
};
function digestMail(lang, name, rows) {
  const m = DG[lang] || DG.en;
  const html = `<!doctype html><html><body style="margin:0;background:#f4f3fa;padding:28px 12px;font-family:'Segoe UI',Helvetica,Arial,sans-serif"><table role="presentation" width="100%"><tr><td align="center"><table role="presentation" width="460" style="max-width:460px;width:100%;background:#fff;border-radius:16px;border:1px solid #e6e3f3">
<tr><td style="padding:24px 26px 6px;font:700 15px/1.3 'Segoe UI',Arial;color:#16142a">Ghostdesk · ${esc2(name)}</td></tr>
${rows.map(([k, v]) => `<tr><td style="padding:8px 26px;border-top:1px solid #f0eef8;font:400 14px/1.4 'Segoe UI',Arial;color:#3c3a52"><span style="float:right;font-weight:700;color:#16142a">${esc2(v)}</span>${esc2(k)}</td></tr>`).join("")}
<tr><td style="padding:18px 26px 26px"><a href="https://panel.midnightghost.shop/" style="display:inline-block;background:#5b4ce0;color:#fff;text-decoration:none;font:600 14px 'Segoe UI',Arial;padding:11px 18px;border-radius:10px">${m.open}</a></td></tr></table></td></tr></table></body></html>`;
  return { subject: m.s(name), html, text: rows.map(([k, v]) => `${k}: ${v}`).join("\n") + "\n\nhttps://panel.midnightghost.shop/" };
}
const esc2 = v => String(v).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
async function dailyDigest(env) {
  const end = new Date(); end.setUTCHours(0, 0, 0, 0); const a = end.getTime() - DAY, b = end.getTime();
  const orgs = (await env.DB.prepare("SELECT id,name,cfg FROM orgs").all()).results.map(o => ({ ...o, cfg: JSON.parse(o.cfg) })).filter(o => o.cfg.digest);
  let sent = 0;
  for (const o of orgs.slice(0, 80)) {
    const own = await env.DB.prepare("SELECT email FROM users WHERE org = ? AND role = 'owner' AND active = 1").bind(o.id).first(); if (!own) continue;
    const { results } = await env.DB.prepare("SELECT json FROM orders WHERE org = ? AND t >= ? AND t < ?").bind(o.id, a, b).all();
    let rev = 0, cost = 0, n = 0, ref = 0; for (const r of results) { const x = JSON.parse(r.json); if (x.void) { ref++; continue; } n++; const f = 1 - (x.disc || 0) / 100; for (const [, q, p, c] of x.lines) { rev += q * p * f; cost += q * c; } }
    const { G } = await loadIG(env, o.id), low = Object.values(G).filter(g => g.stock < g.min).length, cur = { EUR: "€", USD: "$", GEL: "₾" }[o.cfg.cur] || "";
    const netRev = rev / (1 + (o.cfg.vat || 0) / 100), lang = o.cfg.lang || "en", m = DG[lang] || DG.en;
    try { await sendMail(env, own.email, digestMail(lang, o.name, [[m.rev, o.cfg.cur === "GEL" ? `${r2(rev).toFixed(2)} ₾` : lang === "fr" ? `${r2(rev).toFixed(2).replace(".", ",")} ${cur}` : `${cur}${r2(rev).toFixed(2)}`], [m.ord, n], [m.fc, netRev ? `${(cost / netRev * 100).toFixed(1)}%` : "–"], [m.ref, ref], [m.low, low]])); sent++; } catch (e) { console.error("digest", o.id, e && e.message); }
  }
  for (const to of String(env.SUPERADMINS || "").split(",").map(x => x.trim()).filter(Boolean)) {
    const c = await env.DB.prepare("SELECT (SELECT count(*) FROM orgs) AS orgs, (SELECT count(*) FROM orgs WHERE created >= ?1 AND created < ?2) AS newOrgs, (SELECT count(*) FROM orders WHERE t >= ?1 AND t < ?2) AS orders, (SELECT count(*) FROM ent WHERE org = '_sys' AND type = 'ticket' AND deleted = 0 AND json_extract(json,'$.status') = 'open') AS tickets").bind(a, b).first();
    try { await sendMail(env, to, digestMail("en", "Platform", [["Restaurants", c.orgs], ["New yesterday", c.newOrgs], ["Orders yesterday", c.orders], ["Open support tickets", c.tickets], ["Owner digests sent", sent]])); } catch (e) { console.error("digest admin", e && e.message); }
  }
}

/* ---------- router ---------- */
function cors(req, env) {
  const o = req.headers.get("Origin") || "", ok = env.ORIGINS.split(",").includes(o);
  return { "Access-Control-Allow-Origin": ok ? o : "https://midnightghost.shop", "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS", "Access-Control-Allow-Headers": "Authorization,Content-Type", "Access-Control-Max-Age": "86400", "Vary": "Origin" };
}
export default {
  async scheduled(event, env, ctx) { ctx.waitUntil(dailyDigest(env)); },
  async fetch(req, env, ctx) {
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
      return json(await H[key](req, env, body, url, params, ctx));
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.code }, e.status);
      if (e instanceof SyntaxError) return json({ error: "bad_json" }, 400);
      console.error(e && e.stack || e);
      return json({ error: "server" }, 500);
    }
  },
};
