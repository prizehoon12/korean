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
import { getFirestore, doc, getDoc, setDoc, collection, query, orderBy, limit, getDocs, serverTimestamp } from 'https://www.gstatic.com/firebasejs/13.4.0/firebase-firestore.js';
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
  return { score: Math.min(score, 50000000), stages: Math.min(Object.keys(sv.clr || {}).length, 1000), dex: Math.min(Object.keys(sv.dex || {}).length, 400000) };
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
#rkBox{margin:10px 0 4px;padding:10px 12px;border-radius:14px;background:#00000014}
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
    <div class="row"><button id="aX">닫기</button></div>`);
  const E = box.querySelector('#aE');
  box.querySelector('#aX').onclick = closeBox;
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
  await setDoc(doc(db, 'ranks', me.uid), { nick: me.nick, ...stats(sv), ts: serverTimestamp() });
  lastSent = s;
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
  me = { uid: user.uid, nick, key };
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

/* ---------- 첫 화면 랭킹 ---------- */
let rankCache = null, rankAt = 0, rankBusy = false;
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
  return me ? `<div class="who"><span><b>${esc(me.nick)}</b> 님으로 로그인했어요</span><button class="s" id="rkAc">계정</button></div>`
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
  el.innerHTML = `<h3>🏆 명예의 전당<small>보스 최고 점수 합계</small></h3>${rankHtml()}${whoHtml()}`;
  el.querySelector('#rkIn')?.addEventListener('click', () => loginForm());
  el.querySelector('#rkAc')?.addEventListener('click', accountMenu);
  if ((!rankCache || Date.now() - rankAt > 30000) && !rankBusy) {
    rankBusy = true;
    loadRank().catch(() => { rankCache = rankCache || []; }).finally(() => { rankBusy = false; const l = document.querySelector('#rkBox .rkL'); if (l) l.outerHTML = rankHtml(); });
  }
}
function refreshRank() { rankAt = 0; const el = document.getElementById('rkBox'); if (el) el.remove(); paintRank(); }

new MutationObserver(() => { mountBtn(); if (!document.getElementById('rkBox')) paintRank(); })
  .observe(document.body, { childList: true, subtree: true });
mountBtn(); paintRank();
