package drivertest

// The fake cards' pages. Each takes the steps its real counterpart takes when
// somebody logs in, uses the panel and logs out, so that a test in a real
// browser meets what a user meets. The scripts are written for these tests;
// nothing of a vendor's is in them. A page says how far it got in its title.

const form = `<form id="f"><input id="u"><input id="p" type="password"><button id="go">Log in</button></form>`

// The iDRAC 9's login: the password in headers, the token from a header of
// the answer, one Redfish request with it, then the panel with the token in
// its address.
const idrac9Login = `<!doctype html><title>login</title>` + form + `<script>
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const v = (id) => '"' + document.getElementById(id).value + '"';
  const r = await fetch('/sysmgmt/2015/bmc/session', {method: 'POST', headers: {user: v('u'), password: v('p')}});
  const token = r.headers.get('XSRF-TOKEN');
  if (r.status !== 201 || (await r.json()).authResult !== 0) { document.title = 'refused'; return; }
  await fetch('/redfish/v1/Managers/iDRAC.Embedded.1/Attributes', {method: 'PATCH', body: '{}',
    headers: {'X-Auth-Token': token, 'Content-Type': 'application/json'}});
  location.href = '/restgui/index.html?' + token;
};
</script>`

const idrac9Panel = `<!doctype html><title>loading</title><button id="out">Log out</button><script>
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
</script>`

const idrac8Login = `<!doctype html><title>Integrated Dell Remote Access Controller 8 - Login</title>` + form + `<script>
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const v = (id) => encodeURIComponent(document.getElementById(id).value);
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

// The Supermicro's page logs in to Redfish first, then sends a real form.
const smcLogin = `<!doctype html><title>login</title><!-- ATEN International -->` + form + `
<form id="real" action="/cgi/login.cgi" method="post"><input type="hidden" name="name"><input type="hidden" name="pwd"><input type="hidden" name="check" value="00"></form><script>
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const v = (id) => document.getElementById(id).value;
  const r = await fetch('/redfish/v1/SessionService/Sessions', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({UserName: v('u'), Password: v('p')})});
  if (r.status !== 201) { document.title = 'refused'; return; }
  const token = r.headers.get('X-Auth-Token'), id = (await r.json()).Id;
  if (token) {
    sessionStorage.setItem('_x_auth', token); sessionStorage.setItem('_sess_idx', id);
    localStorage.setItem('auth', token); localStorage.setItem('idx', id);
  }
  const f = document.getElementById('real');
  f.name.value = btoa(v('u')); f.pwd.value = btoa(v('p')); f.submit();
};
</script>`

const smcMenu = `<!doctype html><title>loading</title><button id="out">Log out</button><script>
function SmcCsrfInsert(name, value) { window.csrf = value; }
SmcCsrfInsert ("CSRF_TOKEN", "TOKEN_HERE");
const auth = sessionStorage.getItem('_x_auth');
(async () => {
  if (!auth) { document.title = 'timed out'; return; }
  const r = await fetch('/redfish/v1//Managers/1', {headers: {'X-Auth-Token': auth}});
  if (r.status === 401) { document.title = 'timed out'; return; }
  const p = await fetch('/cgi/op.cgi', {method: 'POST', body: 'op=x', headers: {CSRF_TOKEN: window.csrf}});
  document.title = r.ok && (await p.text()) === 'page' ? 'dashboard' : 'broken';
})();
document.getElementById('out').onclick = async () => {
  await fetch('/redfish/v1/SessionService/Sessions/' + sessionStorage.getItem('_sess_idx'),
    {method: 'DELETE', headers: {'X-Auth-Token': auth}});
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
