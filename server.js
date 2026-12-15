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
<title>Entrar · Carátula Fi-On</title><link rel="icon" type="image/png" href="/favicon.png?v=2"><link rel="apple-touch-icon" href="/apple-touch-icon.png?v=2"><meta name="robots" content="noindex">
<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Yeseva+One&family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
<style>
:root{--ind:#10069f;--blue:#0915cd;--yel:#f1c400;--ink:#1b1640;--mut:#5d5a7a;--line:#d9d6f0}
*{box-sizing:border-box}html,body{margin:0;min-height:100%}
body{font:16px/1.5 Roboto,system-ui,sans-serif;color:var(--ink);background:linear-gradient(160deg,#fff 0%,#fff 30%,#b9b4ec 62%,var(--ind) 100%);min-height:100vh;display:grid;grid-template-rows:auto 1fr;overflow-x:hidden;position:relative}
svg.rib{position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:0}
header{position:relative;z-index:1;padding:22px max(5vw,16px);display:flex;align-items:center}
header img{height:44px;width:auto}
main{position:relative;z-index:1;display:grid;place-items:center;padding:16px 16px 48px}
form{background:#fff;border-radius:22px;padding:34px 30px 30px;width:100%;max-width:400px;box-shadow:0 24px 60px rgba(16,6,159,.25);border-top:6px solid var(--yel)}
h1{font:400 clamp(28px,5vw,36px)/1.1 "Yeseva One",Georgia,serif;color:var(--ind);margin:0 0 6px}
h1 span{color:var(--yel)}
.sub{color:var(--mut);margin:0 0 18px}
label{display:block;font-weight:500;font-size:14px;margin:16px 0 5px}
input{width:100%;font:16px Roboto,system-ui,sans-serif;padding:12px 14px;border:1.5px solid var(--line);border-radius:12px;background:#fff;color:var(--ink)}
input:focus{outline:none;border-color:var(--ind);box-shadow:0 0 0 3px rgba(16,6,159,.15)}
button{width:100%;margin-top:26px;min-height:50px;border:0;border-radius:30px;background:var(--yel);color:var(--ind);font:700 15px Roboto,sans-serif;letter-spacing:.08em;text-transform:uppercase;cursor:pointer}
button:hover{background:#ffd21f}button:focus-visible{outline:3px solid var(--ind);outline-offset:3px}
.err{background:#fde8e8;color:#9b1c1c;border-radius:10px;padding:10px 12px;font-size:14px;margin:0 0 4px}
</style></head><body>
<svg class="rib" viewBox="0 0 1200 800" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
<path d="M-60 620 C 220 420, 380 900, 640 640 S 980 180, 1260 300" fill="none" stroke="#0915cd" stroke-width="34" stroke-linecap="round"/>
<path d="M820 -40 C 900 160, 1080 120, 1260 220" fill="none" stroke="#f1c400" stroke-width="30" stroke-linecap="round"/>
<path d="M-40 140 C 120 60, 200 220, 330 120" fill="none" stroke="#f1c400" stroke-width="20" stroke-linecap="round" opacity=".9"/>
</svg>
<header><img src="/logo-azul.png" alt="Fi·On" width="166" height="44"></header>
<main><form method="post" action="/login">
<h1>Carátula <span>hipoteca</span></h1>
<p class="sub">Inicia sesión para continuar.</p>
${error ? `<p class="err" role="alert">${esc(error)}</p>` : ""}
<label for="u">Usuario</label><input id="u" name="u" autocomplete="username" required value="${esc(user)}" autofocus>
<label for="p">Contraseña</label><input id="p" name="p" type="password" autocomplete="current-password" required>
<button type="submit">Entrar</button>
</form></main></body></html>`;
}

function appPage(user) {
  const html = fs.readFileSync(path.join(DIR, "index.html"), "utf8");
  const bar = `<span style="align-self:center;font-size:14px;opacity:.9">${esc(user)}</span><a href="/logout" style="display:inline-flex;align-items:center;min-height:42px;padding:0 16px;border-radius:30px;border:1.5px solid rgba(255,255,255,.6);color:#fff;text-decoration:none;font-weight:600">Salir</a>`;
  return html.replace('<div class="acts">', '<div class="acts">' + bar);
}

http
  .createServer((req, res) => {
    const url = new URL(req.url, "http://x");
    const p = url.pathname;

    if (p === "/healthz") return send(res, 200, "ok", "text/plain");
    if (p === "/logo-azul.png" || p === "/logo-blanco.png" || p === "/favicon.png" || p === "/apple-touch-icon.png")
      return send(res, 200, fs.readFileSync(path.join(DIR, p.slice(1))), "image/png", { "Cache-Control": "public, max-age=86400" });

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
