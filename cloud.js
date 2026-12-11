/* 아는 만큼 보인다 — 닉네임 + PIN 로그인, 암호화 저장, 첫 화면 랭킹 (Firebase)
 * index.html은 건드리지 않는다. 배포할 때 build_site.sh가 이 파일을 불러오는 한 줄을 붙인다.
 *
 * 보안 구조
 *  - PIN은 어디에도 그대로 저장하지 않는다. 로그인 비밀번호로만 쓰이고, Firebase가 scrypt로 해시해 보관한다.
 *  - 게임 기록(코인·도감·아바타·클리어)은 브라우저에서 AES-256-GCM으로 암호화한 뒤 올린다.
 *    열쇠는 닉네임+PIN에서 PBKDF2(15만 번)로 만들고 서버로 보내지 않는다 → DB 관리자도 내용을 읽을 수 없다.
 *    열쇠는 이 기기 브라우저(IndexedDB)에 "꺼낼 수 없는 열쇠"로만 보관해 다시 로그인하지 않아도 이어진다.
 *  - 랭킹에는 닉네임·점수·클리어 수·도감 수만 공개된다.
 *  - firebase-config.js 값은 공개돼도 되는 값이다(비밀 아님). 접근 제한은 Firestore 보안 규칙이 맡는다.
 */
import { initializeApp } from 'https://www.gstatic.com/firebasejs/13.4.0/firebase-app.js';
import { getAuth, onAuthStateChanged, signInWithEmailAndPassword, createUserWithEmailAndPassword, signOut, updateProfile } from 'https://www.gstatic.com/firebasejs/13.4.0/firebase-auth.js';
import { getFirestore, doc, getDoc, setDoc, deleteDoc, collection, query, orderBy, limit, getDocs, serverTimestamp } from 'https://www.gstatic.com/firebasejs/13.4.0/firebase-firestore.js';
import { firebaseConfig } from './firebase-config.js';

const app = initializeApp(firebaseConfig);
const auth = getAuth(app), db = getFirestore(app);
const SAVE_KEY = 'wm_save';
const G = () => window.__t?.SV?.() || null;

/* ---------- 암호화 ---------- */
const enc = new TextEncoder(), dec = new TextDecoder();
const hex = s => [...enc.encode(s)].map(b => b.toString(16).padStart(2, '0')).join('');
const b64 = u8 => { let s = ''; for (const b of new Uint8Array(u8)) s += String.fromCharCode(b); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const emailOf = nick => `u${hex(nick)}@wordmatch.game`;
const pwOf = (nick, pin) => `wm-${pin}-${hex(nick).slice(0, 12)}`; // Firebase는 6자 이상 필요

async function deriveKey(nick, pin, uid) {
  const base = await crypto.subtle.importKey('raw', enc.encode(`${nick}\u0000${pin}`), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(`wordmatch:${uid}`), iterations: 150000 },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, str) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(str));
  return { iv: b64(iv), ct: b64(ct) };
}
async function unseal(key, o) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.iv) }, key, unb64(o.ct));
  return dec.decode(pt);
}

/* 열쇠 보관 (IndexedDB, 꺼낼 수 없는 CryptoKey 그대로) */
const idb = () => new Promise((res, rej) => { const r = indexedDB.open('wm_keys', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
async function keyPut(uid, key) { try { const d = await idb(); await new Promise(r => { const t = d.transaction('k', 'readwrite'); t.objectStore('k').put(key, uid); t.oncomplete = r; t.onerror = r; }); } catch {} }
async function keyGet(uid) { try { const d = await idb(); return await new Promise(r => { const q = d.transaction('k').objectStore('k').get(uid); q.onsuccess = () => r(q.result || null); q.onerror = () => r(null); }); } catch { return null; } }
async function keyDel() { try { const d = await idb(); await new Promise(r => { const t = d.transaction('k', 'readwrite'); t.objectStore('k').clear(); t.oncomplete = r; t.onerror = r; }); } catch {} }

/* ---------- 점수 ---------- */
function stats(sv) {
  let score = 0;
  for (const L of Object.values(sv.rank || {})) if (Array.isArray(L) && L[0]) score += Math.round(+L[0].s || 0);
  return { score: Math.min(score, 50000000), stages: Math.min(Object.keys(sv.clr || {}).length, 1000), dex: Math.min(Object.keys(sv.dex || {}).length, 400000), coins: Math.max(0, Math.min(Math.round(+sv.coins || 0), 100000000)) };
}

/* ---------- 화면 ---------- */
const css = document.createElement('style');
css.textContent = `
#acctB{background:#ffffff22;color:#fff;border:1px solid #ffffff66;border-radius:999px;padding:5px 11px;font:800 13px NanumSquareRound,sans-serif;cursor:pointer;white-space:nowrap}
#acct{position:fixed;inset:0;z-index:100;display:none;align-items:center;justify-content:center;background:#000a}
#acct.on{display:flex}
#acct .box{background:#fff8ea;color:#2a1a0f;border-radius:16px;padding:20px;width:min(320px,88vw);box-shadow:0 10px 40px #0008;font-family:NanumSquareRound,sans-serif}
#acct h3{margin:0 0 6px;font-size:20px}
#acct p{margin:0 0 10px;font-size:13px;color:#6a5040;line-height:1.5}
#acct input{display:block;width:100%;box-sizing:border-box;margin:6px 0;padding:11px 12px;border:2px solid #c99a4b;border-radius:12px;font:800 17px NanumSquareRound,sans-serif;background:#fff;color:#2a1a0f}
#acct .row{display:flex;gap:8px;margin-top:10px}
#acct button{flex:1;padding:11px;border:0;border-radius:12px;font:800 15px NanumSquareRound,sans-serif;cursor:pointer;background:#ead9bd;color:#2a1a0f}
#acct button.p{background:#c8372d;color:#fff}
#acct .err{color:#c8372d;font-size:13px;min-height:18px;margin-top:4px}
#acct .box.wide{width:min(720px,96vw);max-height:90vh;overflow:auto}
#adm .tabs{display:flex;gap:6px;flex-wrap:wrap;margin:4px 0 10px}
#adm .tabs button,#adm button.mini{flex:none;width:auto;padding:6px 12px;font-size:13px;border-radius:999px}
#adm .tabs button.on{background:#2a1a0f;color:#fff}
#adm .cards{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;margin-bottom:8px;font-size:12px}
#adm .cards div{background:#00000010;border-radius:10px;padding:8px;text-align:center}
#adm .cards b{display:block;font-size:20px}
#adm .pg{display:flex;gap:8px;align-items:center;justify-content:center;margin:8px 0;font-size:13px}
#adm .hint{font-size:12px;margin-top:8px}
#adm td.act button.sure{background:#c8372d;color:#fff}
#adm textarea{width:100%;box-sizing:border-box;border:2px solid #c99a4b;border-radius:12px;padding:10px;font:700 15px NanumSquareRound,sans-serif}
#adm .bar{display:flex;gap:8px;align-items:center;margin:6px 0 10px}
#adm .bar input{flex:1;margin:0}
#adm table{width:100%;border-collapse:collapse;font-size:13px}
#adm th,#adm td{padding:6px 4px;border-bottom:1px solid #0001;text-align:left;white-space:nowrap}
#adm td.n{font-weight:800;max-width:120px;overflow:hidden;text-overflow:ellipsis}
#adm td.r{text-align:right}
#adm td button{flex:none;width:auto;padding:4px 8px;font-size:12px;border-radius:8px;margin:0 2px 0 0}
#adm tr.ban td{opacity:.55}
#adm h4{margin:14px 0 6px}
#adm .sum{display:flex;gap:10px;flex-wrap:wrap;font-size:13px;margin-bottom:4px}
#adm .sum b{font-size:18px;display:block}
#rkBox{margin:10px 0 4px;padding:10px 12px;border-radius:14px;background:#00000014}
#rkBox .ntc{background:#ffd76a;color:#2a1a0f;border-radius:10px;padding:8px 10px;margin-bottom:8px;font-size:13px;font-weight:800;white-space:pre-wrap;word-break:break-all}
#rkBox h3{margin:0 0 6px;font-size:16px;display:flex;align-items:center;gap:6px}
#rkBox h3 small{margin-left:auto;font-size:12px;opacity:.7;font-weight:700}
#rkBox ol{list-style:none;margin:0;padding:0;font-size:14px}
#rkBox li{display:flex;gap:8px;align-items:center;padding:3px 2px;border-bottom:1px dashed #0002}
#rkBox li:last-child{border:0}
#rkBox li i{width:22px;font-style:normal;font-weight:900;text-align:center}
#rkBox li span{flex:1;font-weight:800;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#rkBox li em{font-style:normal;font-size:11px;opacity:.65}
#rkBox li b{min-width:70px;text-align:right}
#rkBox li.me{background:#ffd76a55;border-radius:8px}
#rkBox .who{display:flex;gap:8px;align-items:center;margin-top:8px;font-size:13px}
#rkBox .who span{flex:1;min-width:0;writing-mode:horizontal-tb}
#rkBox .who button{flex:none!important;width:auto!important;margin:0!important;display:inline-block!important;min-height:0!important;box-shadow:none!important;padding:6px 12px;border-radius:999px;border:0;background:#c8372d;color:#fff;font:800 13px NanumSquareRound,sans-serif;cursor:pointer}
#rkBox .who button.s{background:#0002;color:inherit}
`;
document.head.appendChild(css);

const box = document.createElement('div'); box.id = 'acct'; document.body.appendChild(box);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let busyForm = false;
const showBox = html => { box.innerHTML = `<div class="box">${html}</div>`; box.classList.add('on'); };
const closeBox = () => box.classList.remove('on');
box.addEventListener('click', e => { if (e.target === box && !busyForm) closeBox(); });

const normNick = v => v.trim().replace(/\s+/g, ' ');
function loginForm(msg = '', nick0 = '') {
  showBox(`<h3>로그인</h3>
    <p>닉네임과 PIN 4자리로 로그인하면 기록이 암호화돼 저장되고 랭킹에 이름이 올라가요. 다른 기기에서도 이어서 할 수 있어요.</p>
    <input id="aN" placeholder="닉네임 (2~8글자)" maxlength="8" autocomplete="username" value="${esc(nick0)}">
    <input id="aP" placeholder="PIN 4자리" inputmode="numeric" maxlength="4" type="password" autocomplete="current-password">
    <div class="err" id="aE">${esc(msg)}</div>
    <div class="row"><button class="p" id="aIn">로그인</button><button id="aUp">처음이에요 (가입)</button></div>
    <div class="row"><button id="aX">로그인 없이 하기</button></div>
    <p style="margin:10px 0 0;font-size:12px">PIN은 잊으면 되찾을 수 없어요. 꼭 기억해 두세요.</p>`);
  const N = box.querySelector('#aN'), P = box.querySelector('#aP'), E = box.querySelector('#aE');
  const read = () => {
    const nick = normNick(N.value), pin = P.value.trim();
    if (nick.length < 2 || nick.length > 8) { E.textContent = '닉네임은 2~8글자로 써 주세요.'; return null; }
    if (!/^\d{4}$/.test(pin)) { E.textContent = 'PIN은 숫자 4자리예요.'; return null; }
    return { nick, pin };
  };
  box.querySelector('#aX').onclick = closeBox;
  box.querySelector('#aIn').onclick = async () => {
    const v = read(); if (!v || busyForm) return;
    busyForm = true; E.textContent = '로그인 중…';
    try {
      pending = v;
      const c = await signInWithEmailAndPassword(auth, emailOf(v.nick), pwOf(v.nick, v.pin));
      await startSession(c.user, v.nick, v.pin, false);
    } catch (e) { pending = null; if (auth.currentUser && !me) await signOut(auth).catch(() => {}); E.textContent = errMsg(e, false); }
    busyForm = false;
  };
  box.querySelector('#aUp').onclick = async () => {
    const v = read(); if (!v || busyForm) return;
    busyForm = true; E.textContent = '가입 중…';
    try {
      pending = v;
      const c = await createUserWithEmailAndPassword(auth, emailOf(v.nick), pwOf(v.nick, v.pin));
      await updateProfile(c.user, { displayName: v.nick });
      await c.user.getIdToken(true); // 랭킹 규칙이 토큰 속 닉네임을 확인하므로 새로 받는다
      await startSession(c.user, v.nick, v.pin, true);
    } catch (e) { pending = null; E.textContent = errMsg(e, true); }
    busyForm = false;
  };
  P.onkeydown = e => { if (e.key === 'Enter') box.querySelector('#aIn').click(); };
  setTimeout(() => (nick0 ? P : N).focus(), 50);
}

function errMsg(e, up) {
  const c = e?.code || e?.message || '';
  if (c.includes('email-already-in-use')) return '이미 있는 닉네임이에요. 다른 닉네임을 쓰거나 로그인해 주세요.';
  if (c.includes('invalid-credential') || c.includes('wrong-password') || c.includes('user-not-found') || c.includes('invalid-login')) return up ? '가입하지 못했어요.' : '닉네임이나 PIN이 맞지 않아요.';
  if (c.includes('too-many-requests')) return '너무 여러 번 틀렸어요. 잠시 뒤 다시 해 주세요.';
  if (c.includes('network')) return '인터넷 연결을 확인해 주세요.';
  if (c.includes('decrypt')) return '기록을 열지 못했어요. PIN을 다시 확인해 주세요.';
  return '문제가 생겼어요. 잠시 뒤 다시 해 주세요.';
}

function accountMenu() {
  if (!me) return loginForm();
  showBox(`<h3>${esc(me.nick)} 님</h3>
    <p>기록이 암호화돼 자동으로 저장되고 있어요. 같은 닉네임·PIN으로 다른 기기에서도 이어서 할 수 있어요.</p>
    <div class="err" id="aE"></div>
    <div class="row"><button id="aSave" class="p">지금 저장</button><button id="aOut">로그아웃</button></div>
    ${me.admin ? '<div class="row"><button id="aAdm" class="p" style="background:#2a1a0f">관리자 화면</button></div>' : ''}
    ${me.banned ? '<p style="color:#c8372d">관리자가 랭킹 참여를 막아 두었어요. 기록 저장은 그대로 돼요.</p>' : ''}
    <div class="row"><button id="aX">닫기</button></div>`);
  const E = box.querySelector('#aE');
  box.querySelector('#aX').onclick = closeBox;
  box.querySelector('#aAdm')?.addEventListener('click', adminView);
  box.querySelector('#aSave').onclick = async () => { E.textContent = '저장 중…'; try { await upload(true); E.textContent = '저장했어요.'; } catch { E.textContent = '저장하지 못했어요. 인터넷을 확인해 주세요.'; } };
  box.querySelector('#aOut').onclick = async () => {
    E.textContent = '저장하고 나가는 중…';
    try { await upload(true); } catch {}
    await keyDel(); await signOut(auth);
    localStorage.removeItem(SAVE_KEY); // 같은 기기를 다른 사람이 쓸 수 있으니 이 기기 기록은 지운다(계정에는 남아 있음)
    location.reload();
  };
}

/* 지도 위쪽 계정 버튼 */
const btn = document.createElement('button'); btn.id = 'acctB'; btn.textContent = '로그인';
btn.onclick = () => me ? accountMenu() : loginForm();
function mountBtn() {
  const mh = document.querySelector('#map .mh');
  if (mh && !mh.contains(btn)) { const snd = mh.querySelector('#sndB'); snd ? mh.insertBefore(btn, snd) : mh.appendChild(btn); }
}

/* ---------- 저장·불러오기 ---------- */
let me = null, pending = null, lastSent = '', timer = 0;

async function upload(force = false) {
  if (!me) return;
  const sv = G(); if (!sv) return;
  const s = JSON.stringify(sv); if (!force && s === lastSent) return;
  await setDoc(doc(db, 'saves', me.uid), { v: 1, ...(await seal(me.key, s)), ts: serverTimestamp() });
  lastSent = s;
  if (me.admin) { if (!me.rankGone) { me.rankGone = 1; await deleteDoc(doc(db, 'ranks', me.uid)).catch(() => {}); } }
  else if (!me.banned) await setDoc(doc(db, 'ranks', me.uid), { nick: me.nick, ...stats(sv), ts: serverTimestamp() }).catch(() => {});
}

function applySave(str) {
  const o = JSON.parse(str), sv = G(); if (!sv) return;
  for (const k of Object.keys(sv)) delete sv[k];
  Object.assign(sv, o);
  try { localStorage.setItem(SAVE_KEY, str); } catch {}
  try { if (document.getElementById('map')?.classList.contains('on')) document.querySelector('#nav button[data-v="map"]')?.click(); } catch {}
}

async function startSession(user, nick, pin, isNew) {
  const key = pin ? await deriveKey(nick, pin, user.uid) : await keyGet(user.uid);
  if (!key || !nick) { await signOut(auth); loginForm('PIN을 한 번 더 넣어 주세요.', nick); return; }
  const snap = isNew ? null : await getDoc(doc(db, 'saves', user.uid));
  if (snap?.exists()) {
    let str;
    try { str = await unseal(key, snap.data()); } catch { throw new Error('decrypt'); }
    applySave(str); lastSent = str;
  }
  if (pin) await keyPut(user.uid, key);
  me = { uid: user.uid, nick, key, admin: false, banned: false };
  try { me.admin = (await getDoc(doc(db, 'admins', user.uid))).exists(); } catch {}
  try { me.banned = (await getDoc(doc(db, 'bans', user.uid))).exists(); } catch {}
  if (me.admin) { me.rankGone = 1; deleteDoc(doc(db, 'ranks', user.uid)).catch(() => {}); } // 관리자는 랭킹에 안 나온다
  const sv = G();
  if (sv) { sv.nick = nick; try { localStorage.setItem(SAVE_KEY, JSON.stringify(sv)); } catch {} const h = document.getElementById('hnm'); if (h) h.textContent = nick; }
  if (isNew || !snap?.exists()) await upload(true);
  pending = null;
  btn.textContent = `${nick} ▾`;
  closeBox(); refreshRank();
  clearInterval(timer);
  timer = setInterval(() => upload().catch(() => {}), 10000);
}

onAuthStateChanged(auth, async user => {
  if (!user) { me = null; btn.textContent = '로그인'; clearInterval(timer); refreshRank(); return; }
  if (pending || me) return; // 로그인 창에서 처리 중
  try { await startSession(user, user.displayName || '', null, false); }
  catch { me = null; await signOut(auth).catch(() => {}); }
});
document.addEventListener('visibilitychange', () => { if (document.hidden) upload().catch(() => {}); });
window.addEventListener('pagehide', () => { upload().catch(() => {}); });

/* ---------- 관리자 화면 (word_speed 관리자 화면을 본뜸: 탭 · 통계 카드 · 20명씩 쪽 · 찾기) ---------- */
const fmtT = t => { try { const d = t?.toDate?.(); return d ? `${d.getMonth() + 1}/${d.getDate()} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}` : '-'; } catch { return '-'; } };
const ms = t => t?.toMillis?.() || 0;
const startOfDay = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d.getTime(); };
const startOfWeek = () => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - ((d.getDay() + 6) % 7)); return d.getTime(); };
const AD = { tab: 'home', page: 0, q: '', players: [], bans: [], notice: '' };
async function adminLoad() {
  const [r, b, n] = await Promise.all([
    getDocs(query(collection(db, 'ranks'), orderBy('score', 'desc'), limit(3000))),
    getDocs(collection(db, 'bans')),
    getDoc(doc(db, 'meta', 'notice')).catch(() => null)]);
  AD.players = r.docs.map(d => ({ id: d.id, ...d.data() }));
  AD.bans = b.docs.map(d => ({ id: d.id, ...d.data() }));
  AD.notice = n?.exists() ? n.data().text || '' : '';
}
async function adminView() {
  if (!me?.admin) return;
  showBox('<div id="adm"><h3>관리자</h3><p>불러오는 중…</p></div>');
  box.querySelector('.box').classList.add('wide');
  try { await adminLoad(); } catch (e) { box.querySelector('#adm p').textContent = '불러오지 못했어요: ' + (e.code || e.message); return; }
  adminDraw();
}
function adminDraw() {
  const el = box.querySelector('#adm'); if (!el) return;
  const P = AD.players, day = startOfDay(), wk = startOfWeek();
  const tabs = [['home', '플레이어 현황'], ['recent', '최근 활동'], ['ban', `차단 (${AD.bans.length})`], ['notice', '공지']];
  let body = '';
  if (AD.tab === 'home' || AD.tab === 'recent') {
    const src = AD.tab === 'recent' ? [...P].sort((x, y) => ms(y.ts) - ms(x.ts)) : P;
    const list = src.filter(p => !AD.q || String(p.nick).includes(AD.q));
    const pages = Math.max(1, Math.ceil(list.length / 20)); AD.page = Math.min(AD.page, pages - 1);
    const rows = list.slice(AD.page * 20, AD.page * 20 + 20);
    body = `${AD.tab === 'home' ? `<div class="cards"><div><b>${P.length}</b>전체 플레이어</div><div><b>${P.filter(p => ms(p.ts) >= day).length}</b>오늘 접속</div><div><b>${P.filter(p => ms(p.ts) >= wk).length}</b>이번 주 접속</div><div><b>${P.reduce((s, p) => s + (+p.stages || 0), 0).toLocaleString()}</b>누적 클리어</div></div>` : ''}
      <div class="bar"><input id="admQ" placeholder="닉네임으로 찾기" value="${esc(AD.q)}"><button id="admR" class="mini">새로고침</button></div>
      <table><tr><th>${AD.tab === 'home' ? '순위' : '#'}</th><th>닉네임</th><th class="r">점수</th><th class="r">클리어</th><th class="r">도감</th><th class="r">코인</th><th>마지막 저장</th><th></th></tr>
      ${rows.map((p, i) => `<tr><td>${AD.page * 20 + i + 1}</td><td class="n">${esc(p.nick)}</td><td class="r">${(+p.score || 0).toLocaleString()}</td><td class="r">${+p.stages || 0}</td><td class="r">${(+p.dex || 0).toLocaleString()}</td><td class="r">${(+p.coins || 0).toLocaleString()}</td><td>${fmtT(p.ts)}</td>
        <td class="act"><button data-a="ban" data-id="${p.id}" data-n="${esc(p.nick)}">차단</button><button data-a="del" data-id="${p.id}">랭킹 삭제</button><button data-a="wipe" data-id="${p.id}">기록 초기화</button></td></tr>`).join('') || '<tr><td colspan="8">아직 없어요</td></tr>'}
      </table>
      <div class="pg"><button id="pgP" class="mini" ${AD.page ? '' : 'disabled'}>이전</button><span>${AD.page + 1} / ${pages} 쪽 · ${list.length}명</span><button id="pgN" class="mini" ${AD.page < pages - 1 ? '' : 'disabled'}>다음</button></div>
      <p class="hint">차단: 랭킹에서 빠지고 다시 못 올라와요(게임·저장은 돼요). 랭킹 삭제: 지금 줄만 지워요(다음 저장 때 다시 올라와요). 기록 초기화: 저장된 기록과 랭킹을 모두 지워요(되돌릴 수 없어요). 버튼은 두 번 눌러야 실행돼요.</p>`;
  } else if (AD.tab === 'ban') {
    body = AD.bans.length ? `<table><tr><th>닉네임</th><th>차단한 때</th><th></th></tr>${AD.bans.map(b => `<tr><td class="n">${esc(b.nick || b.id)}</td><td>${fmtT(b.ts)}</td><td class="act"><button data-a="unban" data-id="${b.id}">차단 풀기</button></td></tr>`).join('')}</table>
      <p class="hint">차단을 풀면 그 사람이 다음에 저장할 때 랭킹에 다시 올라와요.</p>` : '<p>차단된 플레이어가 없어요.</p>';
  } else {
    body = `<p>적어서 올리면 모든 플레이어의 첫 화면 랭킹 위에 공지가 떠요. 300자까지, 글자로만 보여요.</p>
      <textarea id="ntT" maxlength="300" rows="4">${esc(AD.notice)}</textarea>
      <div class="row"><button id="ntS" class="p">공지 올리기</button><button id="ntD">공지 내리기</button></div><div class="err" id="ntE"></div>`;
  }
  el.innerHTML = `<h3>관리자</h3><div class="tabs">${tabs.map(([k, n]) => `<button data-t="${k}" class="${AD.tab === k ? 'on' : ''}">${n}</button>`).join('')}</div>${body}
    <p class="hint">게임 기록은 각자의 PIN으로 암호화돼 있어 관리자도 내용은 볼 수 없어요. 계정 자체를 지우려면 Firebase 콘솔 → Authentication에서 지워 주세요.</p>
    <div class="row"><button id="admX">닫기</button></div>`;
  el.querySelectorAll('.tabs button').forEach(b => b.onclick = () => { AD.tab = b.dataset.t; AD.page = 0; adminDraw(); });
  el.querySelector('#admX').onclick = () => { closeBox(); box.querySelector('.box')?.classList.remove('wide'); };
  el.querySelector('#admR')?.addEventListener('click', adminView);
  el.querySelector('#pgP')?.addEventListener('click', () => { AD.page--; adminDraw(); });
  el.querySelector('#pgN')?.addEventListener('click', () => { AD.page++; adminDraw(); });
  const q = el.querySelector('#admQ'); if (q) q.oninput = () => { AD.q = q.value.trim(); AD.page = 0; const pos = q.selectionStart; adminDraw(); const n = box.querySelector('#admQ'); n.focus(); n.setSelectionRange(pos, pos); };
  const nt = async text => { const E = el.querySelector('#ntE'); E.textContent = '올리는 중…'; try { await setDoc(doc(db, 'meta', 'notice'), { text, ts: serverTimestamp() }); AD.notice = text; noticeCache = null; E.textContent = text ? '공지를 올렸어요.' : '공지를 내렸어요.'; } catch (e) { E.textContent = '실패: ' + (e.code || e.message); } };
  el.querySelector('#ntS')?.addEventListener('click', () => nt(el.querySelector('#ntT').value.trim().slice(0, 300)));
  el.querySelector('#ntD')?.addEventListener('click', () => { el.querySelector('#ntT').value = ''; nt(''); });
  el.querySelectorAll('td.act button').forEach(b => b.onclick = async () => {
    const a = b.dataset.a, id = b.dataset.id;
    if (!b.dataset.sure) { b.dataset.sure = 1; b.textContent = '정말요?'; b.classList.add('sure'); return; }
    b.disabled = true; b.textContent = '…';
    try {
      if (a === 'ban') { await setDoc(doc(db, 'bans', id), { nick: b.dataset.n, ts: serverTimestamp() }); await deleteDoc(doc(db, 'ranks', id)); AD.players = AD.players.filter(p => p.id !== id); AD.bans.push({ id, nick: b.dataset.n }); }
      if (a === 'unban') { await deleteDoc(doc(db, 'bans', id)); AD.bans = AD.bans.filter(x => x.id !== id); }
      if (a === 'del') { await deleteDoc(doc(db, 'ranks', id)); AD.players = AD.players.filter(p => p.id !== id); }
      if (a === 'wipe') { await deleteDoc(doc(db, 'saves', id)); await deleteDoc(doc(db, 'ranks', id)); AD.players = AD.players.filter(p => p.id !== id); }
      rankAt = 0; adminDraw();
    } catch (e) { b.textContent = '실패'; }
  });
}
if (new URLSearchParams(location.search).has('admin')) setTimeout(() => me?.admin ? adminView() : loginForm('관리자 계정으로 로그인해 주세요.'), 2500);

/* ---------- 첫 화면 랭킹 ---------- */
let rankCache = null, rankAt = 0, rankBusy = false, noticeCache = null;
async function loadRank() {
  const q = query(collection(db, 'ranks'), orderBy('score', 'desc'), limit(10));
  const s = await getDocs(q);
  rankCache = s.docs.map(d => ({ id: d.id, ...d.data() })); rankAt = Date.now();
}
function rankHtml() {
  const list = rankCache;
  if (!list) return '<p class="note rkL">랭킹을 불러오는 중…</p>';
  if (!list.length) return '<p class="note rkL">아직 기록이 없어요. 첫 번째 주인공이 되어 보세요!</p>';
  return `<ol class="rkL">${list.map((r, i) => `<li class="${me && r.id === me.uid ? 'me' : ''}"><i>${['🥇', '🥈', '🥉'][i] || i + 1}</i><span>${esc(r.nick)}</span><em>클리어 ${+r.stages || 0} · 도감 ${+r.dex || 0}</em><b>${(+r.score || 0).toLocaleString()}</b></li>`).join('')}</ol>`;
}
function whoHtml() {
  return me ? `<div class="who"><span><b>${esc(me.nick)}</b> 님으로 로그인했어요</span>${me.admin ? '<button class="s" id="rkAd">관리자</button>' : ''}<button class="s" id="rkAc">계정</button></div>`
    : `<div class="who"><span>로그인하면 기록이 저장되고 랭킹에 올라가요</span><button id="rkIn">로그인·가입</button></div>`;
}
function isIntro(card) {
  const h = card.querySelector('h2');
  return h && h.textContent.trim() === '아는 만큼 보인다' && !card.querySelector('#nkI');
}
function paintRank() {
  const card = document.getElementById('card'); if (!card || !isIntro(card)) return;
  let el = card.querySelector('#rkBox');
  if (!el) { el = document.createElement('div'); el.id = 'rkBox'; card.querySelector('h2').insertAdjacentElement('afterend', el); }
  el.innerHTML = `${noticeCache ? `<div class="ntc">📢 ${esc(noticeCache)}</div>` : ''}<h3>🏆 명예의 전당<small>보스 최고 점수 합계</small></h3>${rankHtml()}${whoHtml()}`;
  el.querySelector('#rkIn')?.addEventListener('click', () => loginForm());
  el.querySelector('#rkAc')?.addEventListener('click', accountMenu);
  el.querySelector('#rkAd')?.addEventListener('click', adminView);
  if ((!rankCache || Date.now() - rankAt > 30000) && !rankBusy) {
    rankBusy = true;
    getDoc(doc(db, 'meta', 'notice')).then(n => { const t = n.exists() ? n.data().text || '' : ''; if (t !== (noticeCache || '')) { noticeCache = t; document.getElementById('rkBox')?.remove(); paintRank(); } }).catch(() => {});
    loadRank().catch(() => { rankCache = rankCache || []; }).finally(() => { rankBusy = false; const l = document.querySelector('#rkBox .rkL'); if (l) l.outerHTML = rankHtml(); });
  }
}
function refreshRank() { rankAt = 0; const el = document.getElementById('rkBox'); if (el) el.remove(); paintRank(); }

new MutationObserver(() => { mountBtn(); if (!document.getElementById('rkBox')) paintRank(); })
  .observe(document.body, { childList: true, subtree: true });
mountBtn(); paintRank();
