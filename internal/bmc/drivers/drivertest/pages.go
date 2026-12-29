package drivertest

// The fake cards' pages. Each takes the steps its real counterpart takes when
// somebody logs in, uses the panel and logs out, so that a test in a real
// browser meets what a user meets. The scripts are written for these tests;
// nothing of a vendor's is in them. A page says how far it got in its title.

const form = `<form id="f"><input id="u"><input id="p" type="password"><button id="go">Log in</button></form>`

// The iDRAC 9's login: the password in the Authorization header (likely, after
// a trace of a real card without it), the token from a header of
// the answer, one Redfish request with it, then the panel with the token in
// its address.
const idrac9Login = `<!doctype html><title>login</title>` + form + `<script>
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const v = (id) => document.getElementById(id).value;
  const r = new XMLHttpRequest();
  r.open('POST', '/sysmgmt/2015/bmc/session');
  r.setRequestHeader('Authorization', 'Basic ' + btoa(v('u') + ':' + v('p')));
  await new Promise((done) => { r.onloadend = done; r.send(); });
  const token = r.getResponseHeader('XSRF-TOKEN');
  if (r.status !== 201 || JSON.parse(r.responseText).authResult !== 0) { document.title = 'refused'; return; }
  await fetch('/redfish/v1/Managers/iDRAC.Embedded.1/Attributes', {method: 'PATCH', body: '{}',
    headers: {'X-Auth-Token': token, 'Content-Type': 'application/json'}});
  location.href = '/restgui/index.html?' + token;
};
</script>`

const idrac9Panel = `<!doctype html><title>loading</title><button id="out">Log out</button><button id="kvm">Console</button><script>
const token = location.search.slice(1);
(async () => {
  const a = await fetch('/sysmgmt/2015/server/privileges', {headers: {'XSRF-TOKEN': token}});
  const b = await fetch('/redfish/v1/Systems/System.Embedded.1', {headers: {'X-Auth-Token': token}});
  if (a.status === 401 || b.status === 401) { location.href = '/restgui/start.html'; return; }
  document.title = a.ok && b.ok ? 'dashboard' : 'broken';
})();
document.getElementById('out').onclick = async () => {
  const r = await fetch('/sysmgmt/2015/bmc/session', {method: 'DELETE', headers: {'XSRF-TOKEN': token}});
  document.title = r.ok ? 'logged out' : 'broken';
};
// The console opens at the address the card names, which is its own.
document.getElementById('kvm').onclick = async () => {
  const r = await fetch('/sysmgmt/2015/server/vconsole', {headers: {'XSRF-TOKEN': token}});
  const w = window.open((await r.json()).Location);
  if (!w) { document.title = 'no window'; return; }
  setInterval(() => { try { if (w.document.title === 'console') document.title = 'console'; } catch (e) { document.title = 'elsewhere'; } }, 50);
};
</script>`

// The viewer connects to the address and port in its own address.
const idrac9Viewer = `<!doctype html><title>connecting</title><script>
const q = new URLSearchParams(location.search);
const ws = new WebSocket('wss://' + q.get('ip') + ':' + q.get('kvmport') + '/console');
ws.onopen = () => { document.title = 'console'; };
ws.onerror = () => { document.title = 'no console'; };
</script>`

// The iDRAC8's login has its title from a script, and stops without another one
// that the card sends as text/html.
const idrac8Login = `<!doctype html><title></title><script src="/ImageLoader.jsesp"></script>` + form + `<script>
const lang = async () => (await fetch('/session?aimGetIntProp=x')).headers.get('X_Language').substring(0, 2);
(async () => { document.title = 'Integrated Dell Remote Access Controller 8 - ' + preloadSysSummary() + ' ' + await lang(); })();
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const v = (id) => encodeURIComponent(document.getElementById(id).value);
  await fetch('/data/logout', {method: 'POST'}); // as the card's own page does first
  const r = await fetch('/data/login', {method: 'POST', body: 'user=' + v('u') + '&password=' + v('p'),
    headers: {'Content-Type': 'application/x-www-form-urlencoded'}});
  const x = new DOMParser().parseFromString(await r.text(), 'text/xml');
  if (x.querySelector('authResult').textContent !== '0') { document.title = 'refused'; return; }
  location.href = x.querySelector('forwardUrl').textContent;
};
</script>`

const idrac8Panel = `<!doctype html><title>loading</title><button id="out">Log out</button><script>
const st2 = (/ST2=([0-9a-zA-Z]+)/.exec(location.search) || [])[1] || '';
(async () => {
  (await fetch('/session?getSsnVar=username', {headers: {ST2: st2}})).headers.get('X_Language').substring(0, 2);
  const r = await fetch('/data?get=pwState', {headers: {ST2: st2}});
  document.title = r.ok ? 'dashboard' : 'login';
  if (r.status === 401) location.href = '/login.html';
})();
document.getElementById('out').onclick = async () => {
  document.title = (await fetch('/data/logout', {headers: {ST2: st2}})).ok ? 'logged out' : 'broken';
};
</script>`

// The iLO's page keeps the session key in a cookie that it sets itself.
const iloPage = `<!doctype html><title>loading</title>` + form + `<button id="out">Log out</button><script>
const key = () => (/sessionKey=([0-9a-fA-F]+)/.exec(document.cookie) || [])[1] || '';
const send = (body) => fetch('/json/login_session', {method: 'POST', body: JSON.stringify(body),
  headers: {'Content-Type': 'application/json'}});
async function show() {
  if (!key()) { document.title = 'login'; return; }
  document.title = (await fetch('/json/overview')).ok ? 'dashboard' : 'login';
}
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const v = (id) => document.getElementById(id).value;
  const r = await send({method: 'login', user_login: v('u'), password: v('p')});
  if (!r.ok) { document.title = 'refused'; return; }
  document.cookie = 'sessionKey=' + (await r.json()).session_key + '; path=/';
  show();
};
document.getElementById('out').onclick = async () => {
  const r = await send({method: 'logout', session_key: key()});
  document.cookie = 'sessionKey=; path=/; max-age=0';
  document.title = r.ok ? 'logged out' : 'broken';
};
show();
</script>`

// The Supermicro's page logs in to Redfish first, then to the panel. As on the
// card, every Redfish request goes to https on the page's own host, whatever
// the page came by; a login that gets no answer says nothing, and only the menu
// notices; and a page that is left logs out behind the user's back.
// #nosec G101 -- a header's name in a page for tests
const smcRedfish = `const redfish = (method, path, body, token) => {
  const x = new XMLHttpRequest();
  try {
    x.open(method, 'https://' + location.host + path, false);
    x.setRequestHeader('Content-Type', 'application/json');
    if (token) x.setRequestHeader('X-Auth-Token', token);
    x.send(body ? JSON.stringify(body) : null);
  } catch (e) { return null; }
  return x;
};
`

const smcLogin = `<!doctype html><title>login</title><!-- ATEN International, /cgi/login.cgi -->` + form + `<script>
` + smcRedfish + `
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const v = (id) => document.getElementById(id).value;
  localStorage.setItem('language', 'en');
  if (redfish('GET', '/redfish/v1')) {
    const r = redfish('POST', '/redfish/v1/SessionService/Sessions', {UserName: v('u'), Password: v('p')});
    if (r && r.status === 401) { document.title = 'refused'; return; }
    const token = r && r.getResponseHeader('X-Auth-Token');
    if (token) {
      const id = JSON.parse(r.responseText).Id;
      sessionStorage.setItem('_x_auth', token); sessionStorage.setItem('_sess_idx', id);
      localStorage.setItem('auth', token); localStorage.setItem('idx', id);
    }
  }
  const b = (s) => btoa(s).replace(/\+/g, '%2b');
  const a = await fetch('/cgi/login.cgi', {method: 'POST', body: '?name=' + b(v('u')) + '&pwd=' + b(v('p')) + '&check=00',
    headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'}});
  const to = /url_name=(\w+)/.exec(await a.text());
  if (to) location.href = '/cgi/url_redirect.cgi?url_name=' + to[1];
};
</script>`

const smcMenu = `<!doctype html><title>loading</title><button id="out">Log out</button><script>
` + smcRedfish + `
function SmcCsrfInsert(name, value) {
  const p = XMLHttpRequest.prototype, open = p.open, send = p.send;
  p.open = function (m, u, a, n, w) { open.apply(this, arguments); };
  p.send = function (d) { this.setRequestHeader(name, value); send.apply(this, arguments); };
}
SmcCsrfInsert ("CSRF_TOKEN", "TOKEN_HERE");
const auth = sessionStorage.getItem('_x_auth');
let leaving = true;
window.addEventListener('unload', () => { if (leaving) navigator.sendBeacon('/cgi/logout.cgi'); });
(async () => {
  if (!auth) { document.title = 'timed out'; return; }
  const r = redfish('GET', '/redfish/v1//Managers/1', null, auth);
  if (!r || r.status === 401) { document.title = 'timed out'; return; }
  // Its texts, in the language that the login page kept; without them the page
  // is white.
  const d = new XMLHttpRequest();
  d.open('GET', '/js/lang/dictionary_' + localStorage.getItem('language') + '.js?x=1', false);
  d.send();
  if (d.status !== 200) { document.title = 'white'; return; }
  (0, eval)(d.responseText);
  const p = new XMLHttpRequest();
  p.open('POST', '/cgi/xml_dispatcher.cgi', false);
  p.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded; charset=UTF-8');
  p.setRequestHeader('X-Requested-With', 'XMLHttpRequest');
  p.send('op=Get_PlatformCap.XML&r=(0%2C0)');
  document.title = r.status === 200 && window.dict && p.responseXML && p.responseXML.documentElement ? 'dashboard' : 'broken';
})();
document.getElementById('out').onclick = async () => {
  leaving = false;
  redfish('DELETE', '/redfish/v1/SessionService/Sessions/' + sessionStorage.getItem('_sess_idx'), null, auth);
  location.href = '/cgi/logout.cgi';
};
</script>`

// Older firmware: one login, and a menu that knows nothing of Redfish.
const smcOldLogin = `<!doctype html><title>login</title><!-- ATEN International -->` + form + `
<form id="real" action="/cgi/login.cgi" method="post"><input type="hidden" name="name"><input type="hidden" name="pwd"><input type="hidden" name="check" value="00"></form><script>
document.getElementById('f').onsubmit = (e) => {
  e.preventDefault();
  const v = (id) => document.getElementById(id).value, f = document.getElementById('real');
  f.name.value = btoa(v('u')); f.pwd.value = btoa(v('p')); f.submit();
};
</script>`

const smcOldMenu = `<!doctype html><title>dashboard</title><button id="out">Log out</button><script>
function SmcCsrfInsert(name, value) { window.csrf = value; }
SmcCsrfInsert ("CSRF_TOKEN", "TOKEN_HERE");
document.getElementById('out').onclick = () => { location.href = '/cgi/logout.cgi'; };
</script>`
