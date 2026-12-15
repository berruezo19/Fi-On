// Servidor de la carátula con inicio de sesión.
// Usuarios en la variable de entorno USERS:  "Usuario 1:contraseña1;Usuario 2:contraseña2"
// SESSION_SECRET: texto aleatorio largo para firmar las sesiones.
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const DAYS = 30;
const USERS = new Map(
  (process.env.USERS || "")
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      const i = s.indexOf(":");
      return [s.slice(0, i).trim(), s.slice(i + 1)];
    })
);
if (!USERS.size) console.warn("Aviso: no hay usuarios en USERS; nadie podrá entrar.");

const DIR = __dirname;
const PDF = ["plantilla.pdf", "CARATULA_FI-ON.pdf"].map((f) => path.join(DIR, f)).find((f) => fs.existsSync(f));

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const sign = (v) => crypto.createHmac("sha256", SECRET).update(v).digest("base64url");
const same = (a, b) => {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};

function makeToken(user) {
  const v = Buffer.from(user).toString("base64url") + "." + (Date.now() + DAYS * 864e5);
  return v + "." + sign(v);
}
function readUser(req) {
  const m = (req.headers.cookie || "").match(/(?:^|;\s*)sess=([^;]+)/);
  if (!m) return null;
  const [u, exp, sig] = m[1].split(".");
  if (!u || !exp || !sig) return null;
  const v = u + "." + exp;
  if (!same(sig, sign(v)) || +exp < Date.now()) return null;
  const user = Buffer.from(u, "base64url").toString();
  return USERS.has(user) ? user : null; // si se borra el usuario, se cierra su sesión
}

// Freno a los intentos fallidos: 8 por IP cada 15 minutos.
const fails = new Map();
const ip = (req) => (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
function blocked(k) {
  const f = fails.get(k);
  if (!f) return false;
  if (Date.now() - f.t > 15 * 60e3) { fails.delete(k); return false; }
  return f.n >= 8;
}
function failed(k) {
  const f = fails.get(k);
  if (!f || Date.now() - f.t > 15 * 60e3) fails.set(k, { n: 1, t: Date.now() });
  else f.n++;
}

const SEC = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "same-origin",
  "Strict-Transport-Security": "max-age=31536000",
  "Cache-Control": "no-store",
};
const send = (res, code, body, type = "text/html; charset=utf-8", extra = {}) => {
  res.writeHead(code, { "Content-Type": type, ...SEC, ...extra });
  res.end(body);
};

function loginPage(error = "", user = "") {
  return `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Entrar · Carátula hipoteca</title><meta name="robots" content="noindex">
<style>
:root{color-scheme:light dark;--bg:light-dark(#f2f4fa,#0d1020);--card:light-dark(#fff,#161a30);--ink:light-dark(#10142a,#eef0fa);--mut:light-dark(#5b6075,#a9aec4);--line:light-dark(#d5d8e4,#2c3150);--acc:#0b2fd8}
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{background:var(--bg);color:var(--ink);font:16px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;display:grid;grid-template-rows:auto 1fr}
header{background:var(--acc);color:#fff;padding:16px max(4vw,16px)}h1{margin:0;font-size:26px}
main{display:grid;place-items:center;padding:24px 16px}
form{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px;width:100%;max-width:380px;box-shadow:0 10px 30px rgba(0,0,0,.08)}
h2{margin:0 0 18px;font-size:22px}label{display:block;font-weight:600;font-size:14px;margin:14px 0 4px}
input{width:100%;font:16px system-ui,sans-serif;padding:11px 12px;border:1.5px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink)}
input:focus-visible,button:focus-visible{outline:3px solid #ffb000;outline-offset:2px}
button{width:100%;margin-top:22px;min-height:46px;border:0;border-radius:8px;background:var(--acc);color:#fff;font:600 16px system-ui,sans-serif;cursor:pointer}
.err{background:#fde8e8;color:#9b1c1c;border-radius:8px;padding:10px 12px;font-size:14px;margin:0 0 6px}
</style></head><body>
<header><h1>Carátula hipoteca</h1></header>
<main><form method="post" action="/login">
<h2>Iniciar sesión</h2>
${error ? `<p class="err" role="alert">${esc(error)}</p>` : ""}
<label for="u">Usuario</label><input id="u" name="u" autocomplete="username" required value="${esc(user)}" autofocus>
<label for="p">Contraseña</label><input id="p" name="p" type="password" autocomplete="current-password" required>
<button type="submit">Entrar</button>
</form></main></body></html>`;
}

function appPage(user) {
  const html = fs.readFileSync(path.join(DIR, "index.html"), "utf8");
  const bar = `<span style="align-self:center;font-size:14px;opacity:.9">${esc(user)}</span><a href="/logout" style="display:inline-flex;align-items:center;min-height:42px;padding:0 16px;border-radius:8px;border:1.5px solid rgba(255,255,255,.6);color:#fff;text-decoration:none;font-weight:600">Salir</a>`;
  return html.replace('<div class="acts">', '<div class="acts">' + bar);
}

http
  .createServer((req, res) => {
    const url = new URL(req.url, "http://x");
    const p = url.pathname;

    if (p === "/healthz") return send(res, 200, "ok", "text/plain");

    if (p === "/login" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => { body += c; if (body.length > 4096) req.destroy(); });
      req.on("end", () => {
        const f = new URLSearchParams(body);
        const u = (f.get("u") || "").trim(), pw = f.get("p") || "", k = ip(req);
        if (blocked(k)) return send(res, 429, loginPage("Demasiados intentos. Espera 15 minutos y vuelve a probar.", u));
        const ok = USERS.has(u) && same(pw, USERS.get(u));
        if (!ok) { failed(k); return send(res, 401, loginPage("Usuario o contraseña incorrectos.", u)); }
        fails.delete(k);
        send(res, 303, "", "text/plain", {
          Location: "/",
          "Set-Cookie": `sess=${makeToken(u)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${DAYS * 86400}`,
        });
      });
      return;
    }
    if (p === "/login") return send(res, 200, loginPage());
    if (p === "/logout")
      return send(res, 303, "", "text/plain", { Location: "/login", "Set-Cookie": "sess=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" });

    const user = readUser(req);
    if (!user) return send(res, 303, "", "text/plain", { Location: "/login" });

    if (p === "/" || p === "/index.html") return send(res, 200, appPage(user));
    if (p === "/plantilla.pdf" && PDF) return send(res, 200, fs.readFileSync(PDF), "application/pdf");
    send(res, 404, "No encontrado", "text/plain");
  })
  .listen(PORT, () => console.log("Escuchando en el puerto " + PORT));
