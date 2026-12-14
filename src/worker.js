// CPF HSE Dashboard API - Cloudflare Worker + D1 (own accounts, roles, compact photo storage)
// Roles: admin (everything) | entry (records only under own name) | viewer (read only)
const COLS = ["obs", "inc", "plan", "mh", "cfg"];
const SEED = [["hasan", "Hasan Al-Shawi (Officer)", "admin", "4c72ff9a95e1fe4db458e881dbe8bbd9", "96a21a4e0e410ddaf6abb1f9b5024886b1028eb0b3219f74d3da820300167251"], ["abdullah", "Abdullah Abdulkareem (Advisor)", "entry", "18d41a17bfb2ac15e34ca5016dcaae3d", "8004004f0e13880414bfbc7ecaa07907c29093867806c71ea7046bc1937e37cc"], ["faisal", "Faisal Javed (Advisor)", "entry", "31b8f80329f91f660ddbf2dea27041ec", "4bcf20d3d744f5843e74385fca4a5573443ac6ced46fd41dc9e436c22ffd4c9f"], ["ayoub", "Ayoub Dawood (Officer)", "entry", "98d82cea7b32786374a5baf9b3d90ba1", "7216bcd408d61a2f3a7f0e1ff396d4206f5774628d411e3f61589eb31bf8289b"]];
const ITER = 10000, DAYS = 7;
const enc = new TextEncoder();
const J = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...h } });
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const eq = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
async function pbk(pw, salt) {
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unhex(salt), iterations: ITER }, k, 256));
}
async function hm(secret, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}
let ready = false, SECRET = "";
async function init(db) {
  if (ready) return;
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS records(col TEXT NOT NULL,id TEXT NOT NULL,data TEXT NOT NULL,updated INTEGER,PRIMARY KEY(col,id))"),
    db.prepare("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v)"),
    db.prepare("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,name TEXT,role TEXT,salt TEXT,hash TEXT,pv INTEGER DEFAULT 1,mc INTEGER DEFAULT 0)"),
    db.prepare("CREATE TABLE IF NOT EXISTS fails(username TEXT PRIMARY KEY,n INTEGER,until INTEGER)"),
    db.prepare("CREATE TABLE IF NOT EXISTS photos(id TEXT PRIMARY KEY,mime TEXT,data TEXT,created INTEGER,used INTEGER DEFAULT 0)"),
    db.prepare("INSERT OR IGNORE INTO meta(k,v) VALUES('rev',0)"),
  ]);
  try { await db.prepare("ALTER TABLE photos ADD COLUMN used INTEGER DEFAULT 1").run(); } catch (e) {}
  let s = await db.prepare("SELECT v FROM meta WHERE k='secret'").first();
  if (!s) {
    const v = hex(crypto.getRandomValues(new Uint8Array(32)));
    await db.prepare("INSERT OR IGNORE INTO meta(k,v) VALUES('secret',?1)").bind(v).run();
    s = await db.prepare("SELECT v FROM meta WHERE k='secret'").first();
  }
  SECRET = s.v;
  const c = await db.prepare("SELECT COUNT(*) AS n FROM users").first();
  if (!c || !c.n) await db.batch(SEED.map(u => db.prepare("INSERT OR IGNORE INTO users(username,name,role,salt,hash,pv,mc) VALUES(?1,?2,?3,?4,?5,1,1)").bind(...u)));
  ready = true;
}

// ---------- AI document extraction ----------
const FORMS = ["Safety Tour", "Hazard Hunt", "Inspection", "Audit"];
const DEPTS = ["Oil", "GPP", "Mechanical", "Instrument", "HVAC", "Reliability", "Control System", "Workshop", "Administration"];
const CATS = ["Unsafe Act", "Unsafe Condition", "Positive Observation"], SEV = ["Low", "Medium", "High"], SHIFTS = ["Day", "Night"];
const INCT = ["Incident", "Accident", "Near Miss"], INJ = ["None", "First Aid", "Recordable", "LTI"];
const ASG = ["Operation – Oil – Supervisor", "Operation – Oil – Foreman", "Operation – GPP – Supervisor", "Operation – GPP – Foreman", "Maintenance – Mechanical", "Maintenance – Instrument", "Maintenance – HVAC", "Maintenance – Reliability", "Maintenance – Control System", "Workshop – Coordinator", "Workshop – Supervisor", "Administration – Superintendent", "Administration – Service Coordinator"];
const today = () => new Date(Date.now() + 3 * 3600e3).toISOString().slice(0, 10);
const PROMPT = () => `You are a careful data-entry assistant for the HSE (health, safety, environment) team of an oil processing station (CPF) in Iraq. Read the document and extract every observation/violation and every incident or near miss. The document may be Arabic or English, typed or handwritten, a form, a checklist or a table. Today's date is ${today()}.
Return ONLY a JSON array (no markdown, no commentary). One element per distinct finding or table row. Do not merge different findings and do not split one finding into several. Ignore headers, footers, titles, signatures and blank rows. Element format:
{"kind":"obs" or "inc","form":one of ${JSON.stringify(FORMS)},"type":(incidents only) one of ${JSON.stringify(INCT)},"injury":(incidents only) one of ${JSON.stringify(INJ)},"date":"YYYY-MM-DD" or "","dept":one of ${JSON.stringify(DEPTS)},"loc":"area / unit / equipment location","cat":one of ${JSON.stringify(CATS)},"sev":"Low" or "Medium" or "High","shift":"Day" or "Night","ptw":"permit number","resp":(who must fix it) one of ${JSON.stringify(ASG)} or "","person":"name if written","due":"YYYY-MM-DD" or "","status":"Open" or "Closed","desc":"the finding in clear English, short and factual, keeping equipment tags (e.g. P-101) and numbers","source":"the original wording from the document, max 120 characters","confidence":"high" or "medium" or "low"}
Rules:
- Dates: documents normally write DD/MM/YYYY; output YYYY-MM-DD. Convert Arabic-Indic digits (٠-٩) to normal digits. If the year is missing use the current year. Resolve words like today/yesterday (اليوم/أمس) from today's date. If a date is unreadable use "".
- Departments: النفط/Oil -> "Oil"; الغاز/Gas/GPP -> "GPP"; ميكانيك/Mechanical -> "Mechanical"; أجهزة دقيقة/Instrument -> "Instrument"; تكييف/HVAC -> "HVAC"; موثوقية/Reliability -> "Reliability"; نظام تحكم/Control System/DCS -> "Control System"; الورشة/Workshop -> "Workshop"; إدارة/Administration -> "Administration".
- Activity: جولة سلامة/Safety Tour; صيد المخاطر/Hazard Hunt; تفتيش/Inspection; تدقيق/Audit. Use the one named in the document, otherwise the closest.
- Category: Unsafe Act = a person's behaviour; Unsafe Condition = equipment, area or housekeeping; Positive Observation = good practice.
- Severity: High = risk of serious injury, fire, explosion, gas release or immediate danger; Low = minor housekeeping; otherwise Medium.
- Use "" for anything not clearly stated. Never invent facts, names, dates or numbers. Lower the confidence when handwriting or the scan is hard to read.
- If the document has no such records, return [].`;
const pick = (v, a, d) => (a.includes(v) ? v : d);
const dt = v => (/^\d{4}-\d{2}-\d{2}$/.test(v || "") ? v : "");
const tx = (v, n = 300) => String(v == null ? "" : v).slice(0, n).trim();
function clean(x) {
  if (!x || typeof x !== "object" || !tx(x.desc)) return null;
  const inc = x.kind === "inc";
  const o = { kind: inc ? "inc" : "obs", date: dt(x.date), dept: pick(x.dept, DEPTS, "Oil"), sev: pick(x.sev, SEV, "Medium"), shift: pick(x.shift, SHIFTS, "Day"), desc: tx(x.desc, 500), resp: pick(x.resp, ASG, "") };
  if (inc) { o.type = pick(x.type, INCT, "Incident"); o.inj = pick(x.injury, INJ, "None"); o.lost = 0; }
  else { o.form = pick(x.form, FORMS, FORMS[0]); o.cat = pick(x.cat, CATS, "Unsafe Condition"); o.loc = tx(x.loc, 80); o.ptw = tx(x.ptw, 40); o.person = tx(x.person, 60); o.due = dt(x.due); o.status = x.status === "Closed" ? "Closed" : "Open"; }
  o.conf = pick(x.confidence, ["high", "medium", "low"], "medium"); o.src = tx(x.source, 160);
  return o;
}
function parseOut(t) {
  t = String(t || "");
  const a = t.indexOf("[");
  if (a < 0) { const a2 = t.indexOf("{"), b2 = t.lastIndexOf("}"); try { return a2 >= 0 ? [JSON.parse(t.slice(a2, b2 + 1))] : []; } catch (e) { return []; } }
  const b = t.lastIndexOf("]");
  if (b > a) { try { return JSON.parse(t.slice(a, b + 1)); } catch (e) {} }
  let c = t.lastIndexOf("}");
  while (c > a) { try { return JSON.parse(t.slice(a, c + 1) + "]"); } catch (e) { c = t.lastIndexOf("}", c - 1); } }
  return [];
}
async function viaClaude(env, body) {
  let c;
  if (body.kind === "image") {
    const m = /^data:(image\/\w+);base64,(.+)$/.exec(body.image || "");
    if (!m) throw new Error("bad image");
    c = [{ type: "image", source: { type: "base64", media_type: m[1], data: m[2] } }];
  } else if (body.kind === "pdf") c = [{ type: "document", source: { type: "base64", media_type: "application/pdf", data: String(body.pdf || "") } }];
  else c = [{ type: "text", text: "DOCUMENT:\n" + String(body.text || "") }];
  c.push({ type: "text", text: PROMPT() });
  const r = await fetch("https://api.anthropic.com/v1/messages", { method: "POST", headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" }, body: JSON.stringify({ model: env.CLAUDE_MODEL || "claude-sonnet-5-5", max_tokens: 4000, messages: [{ role: "user", content: c }] }) });
  const j = await r.json();
  if (!r.ok) throw new Error((j.error && j.error.message) || "Claude API error " + r.status);
  return j.content.map(b => b.text || "").join("");
}
async function viaWorkersAI(env, body) {
  if (!env.AI) throw new Error("AI is not configured on this Worker");
  if (body.kind === "pdf") throw new Error("PDF files need the Claude API key. Upload a photo or screenshot of the page instead.");
  if (body.kind === "image") {
    const V = "@cf/meta/llama-3.2-11b-vision-instruct", args = { messages: [{ role: "user", content: PROMPT() }], image: body.image, max_tokens: 3000 };
    let r;
    try { r = await env.AI.run(V, args); }
    catch (e) { if (/agree|licen/i.test(String(e && e.message))) { await env.AI.run(V, { prompt: "agree" }); r = await env.AI.run(V, args); } else throw e; }
    return r.response || r.result || "";
  }
  const r = await env.AI.run("@cf/meta/llama-3.1-8b-instruct", { messages: [{ role: "system", content: PROMPT() }, { role: "user", content: "DOCUMENT:\n" + String(body.text || "") }], max_tokens: 3000 });
  return r.response || "";
}
const cookie = (t, age) => `hse=${t}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;
async function mint(u) {
  const p = `${u.username}~${u.pv}~${Date.now() + DAYS * 864e5}`;
  return `${p}~${await hm(SECRET, p)}`;
}
async function auth(req, db) {
  const m = (req.headers.get("Cookie") || "").match(/(?:^|;\s*)hse=([^;]+)/);
  if (!m) return null;
  const [un, pv, exp, sig] = m[1].split("~");
  if (!sig || +exp < Date.now() || !eq(sig, await hm(SECRET, `${un}~${pv}~${exp}`))) return null;
  const u = await db.prepare("SELECT username,name,role,pv,mc FROM users WHERE username=?1").bind(un).first();
  return u && String(u.pv) === pv ? u : null;
}
const pub = u => ({ username: u.username, name: u.name, role: u.role, mc: u.mc ? 1 : 0 });
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const refs = d => [...["img1", "img2", "caImg"].map(k => d && d[k]), ...((d && Array.isArray(d.ev)) ? d.ev : [])].filter(v => typeof v === "string" && v.startsWith("ph:")).map(v => v.slice(3));
async function dropPhotos(db, ids) { for (const r of ids) { const u = await db.prepare("SELECT 1 AS x FROM records WHERE data LIKE ?1 LIMIT 1").bind(`%"ph:${r}"%`).first(); if (!u) await db.prepare("DELETE FROM photos WHERE id=?1").bind(r).run(); } }
const b64 = buf => { let s = ""; const a = new Uint8Array(buf); for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode(...a.subarray(i, i + 8192)); return btoa(s); };
const bump = db => db.prepare("UPDATE meta SET v=v+1 WHERE k='rev'");
const bad = (m, s = 400) => J({ error: m }, s);
async function setPw(db, un, pw, mc) {
  const salt = rnd(16);
  await db.prepare("UPDATE users SET salt=?1,hash=?2,pv=pv+1,mc=?3 WHERE username=?4").bind(salt, await pbk(pw, salt), mc, un).run();
}
export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (!u.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    const db = env.DB;
    await init(db);
    const p = u.pathname.split("/").filter(Boolean).slice(1), M = req.method;
    if (p[0] === "login" && M === "POST") {
      let b; try { b = await req.json(); } catch (e) { return bad("bad json"); }
      const un = String(b.u || "").toLowerCase().trim(), now = Date.now();
      const f = await db.prepare("SELECT n,until FROM fails WHERE username=?1").bind(un).first();
      if (f && f.until > now) return bad("Too many attempts. Try again in 10 minutes.", 429);
      const row = await db.prepare("SELECT * FROM users WHERE username=?1").bind(un).first();
      const ok = row && eq(await pbk(String(b.p || ""), row.salt), row.hash);
      if (!ok) {
        const n = (f && !(f.until && f.until <= now) ? f.n : 0) + 1;
        await db.prepare("INSERT INTO fails(username,n,until) VALUES(?1,?2,?3) ON CONFLICT(username) DO UPDATE SET n=?2,until=?3").bind(un, n, n >= 5 ? now + 600000 : 0).run();
        return bad("Wrong username or password", 401);
      }
      await db.prepare("DELETE FROM fails WHERE username=?1").bind(un).run();
      return J({ user: pub(row) }, 200, { "Set-Cookie": cookie(await mint(row), DAYS * 86400) });
    }
    if (p[0] === "logout" && M === "POST") return J({ ok: true }, 200, { "Set-Cookie": cookie("", 0) });
    const me = await auth(req, db);
    if (!me) return bad("unauthorized", 401);
    const admin = me.role === "admin";
    if (p[0] === "me") return J({ user: pub(me) });
    if (p[0] === "password" && M === "POST") {
      let b; try { b = await req.json(); } catch (e) { return bad("bad json"); }
      const row = await db.prepare("SELECT * FROM users WHERE username=?1").bind(me.username).first();
      if (!eq(await pbk(String(b.o || ""), row.salt), row.hash)) return bad("Current password is wrong", 403);
      if (String(b.n || "").length < 6) return bad("New password must be at least 6 characters");
      await setPw(db, me.username, String(b.n), 0);
      const nu = await db.prepare("SELECT username,pv FROM users WHERE username=?1").bind(me.username).first();
      return J({ ok: true }, 200, { "Set-Cookie": cookie(await mint(nu), DAYS * 86400) });
    }
    if (p[0] === "users") {
      if (!admin) return bad("admin only", 403);
      if (M === "GET" && !p[1]) return J({ users: (await db.prepare("SELECT username,name,role,mc FROM users ORDER BY role,username").all()).results });
      if (M === "POST" && !p[1]) {
        let b; try { b = await req.json(); } catch (e) { return bad("bad json"); }
        const un = String(b.username || "").toLowerCase().trim();
        if (!/^[a-z0-9._-]{3,30}$/.test(un)) return bad("Username: 3-30 letters/numbers");
        if (!["entry", "viewer"].includes(b.role)) return bad("Role must be entry or viewer");
        if (String(b.password || "").length < 6) return bad("Password must be at least 6 characters");
        if (await db.prepare("SELECT 1 AS x FROM users WHERE username=?1").bind(un).first()) return bad("Username already exists", 409);
        const salt = rnd(16);
        await db.prepare("INSERT INTO users(username,name,role,salt,hash,pv,mc) VALUES(?1,?2,?3,?4,?5,1,1)").bind(un, String(b.name || un).slice(0, 60), b.role, salt, await pbk(String(b.password), salt)).run();
        return J({ ok: true });
      }
      const tu = p[1];
      if (M === "PUT") {
        let b; try { b = await req.json(); } catch (e) { return bad("bad json"); }
        if (b.role && tu === me.username) return bad("You cannot change your own role");
        if (b.role && !["admin", "entry", "viewer"].includes(b.role)) return bad("bad role");
        if (b.role) await db.prepare("UPDATE users SET role=?1 WHERE username=?2").bind(b.role, tu).run();
        if (b.name) await db.prepare("UPDATE users SET name=?1 WHERE username=?2").bind(String(b.name).slice(0, 60), tu).run();
        if (b.password) { if (String(b.password).length < 6) return bad("Password must be at least 6 characters"); await setPw(db, tu, String(b.password), tu === me.username ? 0 : 1); }
        return J({ ok: true });
      }
      if (M === "DELETE") {
        if (tu === me.username) return bad("You cannot delete yourself");
        await db.prepare("DELETE FROM users WHERE username=?1").bind(tu).run();
        return J({ ok: true });
      }
    }
    if (p[0] === "usage" && admin) {
      const a = await db.prepare("SELECT COUNT(*) AS n,COALESCE(SUM(LENGTH(data)),0) AS b FROM records").first();
      const c = await db.prepare("SELECT COUNT(*) AS n,COALESCE(SUM(LENGTH(data)),0) AS b FROM photos").first();
      return J({ records: a.n, photos: c.n, bytes: a.b + c.b });
    }
    if (p[0] === "extract" && M === "POST") {
      if (me.role === "viewer") return bad("read-only account", 403);
      const raw = await req.text();
      if (raw.length > 14000000) return bad("file too large", 413);
      let b; try { b = JSON.parse(raw); } catch (e) { return bad("bad json"); }
      if (!["image", "pdf", "text"].includes(b.kind)) return bad("bad request");
      const claude = !!env.ANTHROPIC_API_KEY;
      try {
        const out = claude ? await viaClaude(env, b) : await viaWorkersAI(env, b);
        const list = parseOut(out);
        return J({ provider: claude ? "Claude" : "Workers AI", records: (Array.isArray(list) ? list : []).slice(0, 30).map(clean).filter(Boolean) });
      } catch (e) { return bad("AI error: " + String((e && e.message) || e).slice(0, 200), 502); }
    }
    if (p[0] === "photo") {
      if (M === "GET" && p[1]) {
        const r = await db.prepare("SELECT mime,data FROM photos WHERE id=?1").bind(p[1]).first();
        if (!r) return bad("not found", 404);
        return new Response(Uint8Array.from(atob(r.data), c => c.charCodeAt(0)), { headers: { "Content-Type": r.mime, "Cache-Control": "private, max-age=31536000, immutable" } });
      }
      if (M === "POST") {
        if (me.role === "viewer") return bad("read-only account", 403);
        const mime = (req.headers.get("Content-Type") || "").split(";")[0];
        if (!["image/webp", "image/jpeg", "image/png"].includes(mime)) return bad("image only");
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 400000) return bad("photo too large", 413);
        const id = rnd(8);
        await db.prepare("DELETE FROM photos WHERE used=0 AND created<?1").bind(Date.now() - 864e5).run();
        await db.prepare("INSERT INTO photos(id,mime,data,created,used) VALUES(?1,?2,?3,?4,0)").bind(id, mime, b64(buf), Date.now()).run();
        return J({ id });
      }
    }
    if (p[0] === "rev" && M === "GET") {
      const r = await db.prepare("SELECT v FROM meta WHERE k='rev'").first();
      return J({ rev: r ? r.v : 0 });
    }
    if (p[0] === "all" && M === "GET") {
      const [r, t] = await db.batch([db.prepare("SELECT col,data FROM records"), db.prepare("SELECT v FROM meta WHERE k='rev'")]);
      const o = { rev: t.results[0] ? t.results[0].v : 0, me: pub(me) };
      for (const c of COLS) o[c] = [];
      for (const x of r.results) if (o[x.col]) o[x.col].push(JSON.parse(x.data));
      return J(o);
    }
    const [col, id] = p;
    if (!COLS.includes(col) || !/^[\w.-]{1,80}$/.test(id || "")) return bad("bad request");
    const old = async () => { const r = await db.prepare("SELECT data FROM records WHERE col=?1 AND id=?2").bind(col, id).first(); return r ? JSON.parse(r.data) : null; };
    if (M === "PUT") {
      if (me.role === "viewer") return bad("read-only account", 403);
      const body = await req.text();
      if (body.length > 20000) return bad("record too large", 413);
      let d; try { d = JSON.parse(body); } catch (e) { return bad("bad json"); }
      const o = await old();
      const nb = JSON.parse(body);
      const evOk = (oe, ne) => Array.isArray(ne) && (oe || []).every(r => ne.includes(r));
      if (!admin) {
        if (col === "mh" || col === "cfg") return bad("admin only", 403);
        if (col === "plan" && o) return bad("only admin can edit existing records", 403);
        if ((col === "obs" || col === "inc") && o) {
          d = { ...o };
          for (const k of col === "obs" ? ["ca", "caDate", "caImg"] : []) { if (nb[k] === undefined) delete d[k]; else d[k] = nb[k]; }
          if (evOk(o.ev, nb.ev)) d.ev = nb.ev;
        } else {
          d.by = me.name;
          if (col === "obs") { d.status = "Open"; delete d.ca; delete d.caDate; delete d.caImg; }
        }
      }
      if (Array.isArray(d.ev)) d.ev = d.ev.filter(r => typeof r === "string" && /^ph:[0-9a-f]{16}$/.test(r)).slice(0, 12); else delete d.ev;
      d.id = id;
      const st = [db.prepare("INSERT INTO records(col,id,data,updated) VALUES(?1,?2,?3,?4) ON CONFLICT(col,id) DO UPDATE SET data=excluded.data,updated=excluded.updated").bind(col, id, JSON.stringify(d), Date.now()), bump(db)];
      const rs = refs(d);
      if (rs.length) st.push(db.prepare(`UPDATE photos SET used=1 WHERE id IN (${rs.map((_, i) => "?" + (i + 1)).join(",")})`).bind(...rs));
      await db.batch(st);
      if (o) { const keep = new Set(rs); await dropPhotos(db, refs(o).filter(r => !keep.has(r))); }
      return J({ ok: true });
    }
    if (M === "DELETE") {
      if (!admin) return bad("admin only", 403);
      const o = await old();
      await db.batch([db.prepare("DELETE FROM records WHERE col=?1 AND id=?2").bind(col, id), bump(db)]);
      if (o) await dropPhotos(db, refs(o));
      return J({ ok: true });
    }
    return bad("not found", 404);
  },
};
