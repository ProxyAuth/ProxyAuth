
pub const SCRIPT_HTML: &str = r##"<div class="centered-div" id="pa-antibot">
  <p id="status">__PREPARING__</p>
  <div id="progress" style="display:block"><div class="bar-inner" id="pa-fill"></div></div>
  <p id="pa-stats" style="font:12px/1.4 monospace;opacity:.75;margin:0">&nbsp;</p>
  <noscript><p class="error-code">__NOSCRIPT__</p></noscript>
</div>
<script src="__SRC__"></script>"##;

/// Le script de la vérification, servi une seule fois à
/// `/.proxyauth/antibot/js/<jeton>.js` : version minifiée, sans aucun
/// commentaire, de `antibot_js/challenge.js` (`tools/minify-antibot-js.sh`
/// la régénère après une modification de la source).
pub const MAIN_JS: &str = include_str!("antibot_js/challenge.min.js");

/// La recherche de nonce, exécutée dans les Web Workers : version minifiée
/// de `antibot_js/worker.js`.
pub const WORKER_JS: &str = include_str!("antibot_js/worker.min.js");

/// Page par défaut, au style de ProxyAuth. `{{ title }}` et `{{ script }}`
/// sont remplacés à chaque envoi.
pub const DEFAULT_PAGE: &str = r##"<!DOCTYPE html>
<html lang="{{ lang }}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex,nofollow">
<meta name="theme-color" content="#0a0b09">
<meta name="color-scheme" content="dark">
<title>{{ title }}</title>
<style>
:root { --background:#0a0b09; --surface:#11130f; --surface-light:#191c16; --border:#292e24; --accent:#d7ff45; --blue:#83d2ff; --text:#f0f2e9; --muted:#92978a; }
* { box-sizing:border-box; }
html { min-height:100%; background:var(--background); }
body { margin:0; min-height:100vh; color:var(--text); background:radial-gradient(ellipse at 50% 40%, #202817 0%, transparent 55%), var(--background); font-family:Inter, system-ui, sans-serif; }
.proxy-shell { min-height:100vh; display:flex; flex-direction:column; }
.proxy-header { min-height:76px; padding:0 7%; display:flex; align-items:center; justify-content:space-between; gap:16px; border-bottom:1px solid var(--border); }
.brand { display:flex; align-items:center; gap:12px; font-size:21px; font-weight:750; letter-spacing:-1px; }
.brand-mark { width:34px; height:34px; display:grid; place-items:center; background:var(--accent); color:#0a0b09; border-radius:8px; font-weight:900; }
.brand-accent { color:var(--accent); }
.security-label, .eyebrow, .encrypted { font-family:monospace; font-size:11px; letter-spacing:1.5px; }
.security-label { color:var(--muted); }
.status-dot { display:inline-block; width:7px; height:7px; margin-right:7px; border-radius:50%; background:var(--accent); box-shadow:0 0 10px var(--accent); animation:proxy-pulse 1.8s infinite; }
.proxy-main { flex:1; display:grid; place-items:center; padding:55px 20px; }
.verification-card { width:100%; max-width:620px; padding:42px; background:rgba(17,19,15,.94); border:1px solid var(--border); border-radius:16px; box-shadow:0 25px 90px #0008; }
.card-top { display:flex; justify-content:space-between; align-items:center; gap:12px; }
.eyebrow { color:var(--accent); }
.encrypted { color:var(--blue); font-size:10px; }
.icon-container { margin:38px 0 24px; }
.shield { width:58px; height:58px; display:grid; place-items:center; color:var(--accent); background:#d7ff4512; border:1px solid #d7ff4540; border-radius:16px; font-size:28px; }
h1 { margin:0 0 16px; font-size:clamp(25px,5vw,34px); letter-spacing:-1.2px; line-height:1.2; }
.description { max-width:490px; color:var(--muted); font-size:15px; line-height:1.8; }
.challenge-container { margin-top:32px; padding:20px; background:var(--surface-light); border:1px solid var(--border); border-radius:10px; overflow-wrap:anywhere; }
.footer-info { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; margin-top:35px; padding-top:22px; border-top:1px solid var(--border); font-family:monospace; font-size:10px; letter-spacing:1px; color:var(--muted); }
.footer-info strong { color:var(--text); }
.proxy-footer { padding:22px 7%; display:flex; justify-content:space-between; gap:15px; border-top:1px solid var(--border); color:var(--muted); font-family:monospace; font-size:10px; }
.proxy-footer a { color:var(--blue); text-decoration:none; }
.proxy-footer a:hover { color:var(--accent); }
.centered-div { text-align:center; }
#status { max-width:430px; margin:18px auto; color:var(--muted); font-size:14px; font-variant-numeric:tabular-nums; }
#progress { display:none; width:min(100%,340px); height:9px; margin:25px auto; border:1px solid #d7ff4540; border-radius:20px; overflow:hidden; background:#080a07; }
.bar-inner { width:0; height:100%; border-radius:inherit; background:linear-gradient(90deg,var(--accent),var(--blue)); box-shadow:0 0 16px #d7ff4559; transition:width .25s ease-in; }
.error-code { max-width:100%; padding:15px; overflow-x:auto; border:1px solid var(--border); border-radius:10px; background:#080a07; color:#ff6868; text-align:left; }
@keyframes proxy-pulse { 0%,100% { opacity:1; } 50% { opacity:.35; } }
@media (max-width:600px) { .proxy-header { padding:0 20px; } .security-label { font-size:9px; } .verification-card { padding:25px 20px; } .proxy-footer { flex-direction:column; padding:20px; } }
@media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation-duration:.01ms !important; transition-duration:.01ms !important; } }
</style>
</head>
<body id="top">
<div class="proxy-shell">
  <header class="proxy-header">
    <div class="brand"><span class="brand-mark">P</span><span>Proxy<span class="brand-accent">Auth</span></span></div>
    <span class="security-label"><span class="status-dot"></span>SECURITY GATEWAY</span>
  </header>
  <main class="proxy-main">
    <section class="verification-card">
      <div class="card-top"><span class="eyebrow">ACCESS CONTROL / 01</span><span class="encrypted">TLS SECURED</span></div>
      <div class="icon-container"><div class="shield" aria-hidden="true">✓</div></div>
      <h1 id="title">{{ title }}</h1>
      <p class="description">{{ description }}</p>
      <div class="challenge-container">
        {{ script }}
      </div>
      <div class="footer-info"><span>PROTECTED BY</span><strong>PROXYAUTH</strong></div>
    </section>
  </main>
  <footer class="proxy-footer">
    <span>ProxyAuth Security Infrastructure</span>
    <span><a href="https://proxyauth.app">ProxyAuth</a></span>
  </footer>
</div>
</body>
</html>
"##;
