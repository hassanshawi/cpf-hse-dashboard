// CPF HSE Dashboard API – Cloudflare Worker + D1
// Variables (set in the dashboard, Settings > Variables and secrets):
//   TEAM_DOMAIN  e.g. yourteam.cloudflareaccess.com   (no https://)
//   POLICY_AUD   Application Audience (AUD) tag of the Access application
//   ADMIN_EMAILS comma-separated admin emails (can delete records)
//   OPEN_MODE    "1" = no login (testing only, before Access is set up)
const COLS = ["obs", "inc", "plan", "mh", "cfg"];
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
let ready = false;
async function init(db) {
  if (ready) return;
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS records(col TEXT NOT NULL,id TEXT NOT NULL,data TEXT NOT NULL,updated INTEGER,PRIMARY KEY(col,id))"),
    db.prepare("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v INTEGER)"),
    db.prepare("INSERT OR IGNORE INTO meta(k,v) VALUES('rev',0)"),
  ]);
  ready = true;
}
const b64 = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
async function who(req, env) {
  const t = req.headers.get("Cf-Access-Jwt-Assertion");
  if (t && env.TEAM_DOMAIN && env.POLICY_AUD) {
    try {
      const [h, p, s] = t.split("."), dec = new TextDecoder();
      const hd = JSON.parse(dec.decode(b64(h))), pl = JSON.parse(dec.decode(b64(p)));
      if (![].concat(pl.aud).includes(env.POLICY_AUD) || pl.exp * 1000 < Date.now() || pl.iss !== "https://" + env.TEAM_DOMAIN) return null;
      const jw = await (await fetch(`https://${env.TEAM_DOMAIN}/cdn-cgi/access/certs`, { cf: { cacheTtl: 3600, cacheEverything: true } })).json();
      const k = jw.keys.find(x => x.kid === hd.kid);
      if (!k) return null;
      const key = await crypto.subtle.importKey("jwk", k, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      if (!(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64(s), new TextEncoder().encode(h + "." + p)))) return null;
      return { email: String(pl.email || "").toLowerCase(), open: false };
    } catch (e) { return null; }
  }
  if (env.OPEN_MODE === "1" && !(env.TEAM_DOMAIN && env.POLICY_AUD)) return { email: "open-mode", open: true };
  return null;
}
export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (!u.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    const me = await who(req, env);
    if (!me) return J({ error: "unauthorized" }, 401);
    const admins = (env.ADMIN_EMAILS || "").toLowerCase().split(",").map(x => x.trim()).filter(Boolean);
    me.admin = me.open || admins.includes(me.email);
    const db = env.DB;
    await init(db);
    const p = u.pathname.split("/").filter(Boolean).slice(1);
    if (p[0] === "rev" && req.method === "GET") {
      const r = await db.prepare("SELECT v FROM meta WHERE k='rev'").first();
      return J({ rev: r ? r.v : 0 });
    }
    if (p[0] === "all" && req.method === "GET") {
      const [r, t] = await db.batch([db.prepare("SELECT col,data FROM records"), db.prepare("SELECT v FROM meta WHERE k='rev'")]);
      const o = { rev: t.results[0] ? t.results[0].v : 0, me };
      for (const c of COLS) o[c] = [];
      for (const x of r.results) if (o[x.col]) o[x.col].push(JSON.parse(x.data));
      return J(o);
    }
    const [col, id] = p;
    if (!COLS.includes(col) || !/^[\w.-]{1,80}$/.test(id || "")) return J({ error: "bad request" }, 400);
    if (req.method === "PUT") {
      const body = await req.text();
      if (body.length > 1500000) return J({ error: "too large" }, 413);
      let d; try { d = JSON.parse(body); } catch (e) { return J({ error: "bad json" }, 400); }
      d.id = id;
      await db.batch([
        db.prepare("INSERT INTO records(col,id,data,updated) VALUES(?1,?2,?3,?4) ON CONFLICT(col,id) DO UPDATE SET data=excluded.data,updated=excluded.updated").bind(col, id, JSON.stringify(d), Date.now()),
        db.prepare("UPDATE meta SET v=v+1 WHERE k='rev'"),
      ]);
      return J({ ok: true });
    }
    if (req.method === "DELETE") {
      if (!me.admin) return J({ error: "admin only" }, 403);
      await db.batch([db.prepare("DELETE FROM records WHERE col=?1 AND id=?2").bind(col, id), db.prepare("UPDATE meta SET v=v+1 WHERE k='rev'")]);
      return J({ ok: true });
    }
    return J({ error: "not found" }, 404);
  },
};
