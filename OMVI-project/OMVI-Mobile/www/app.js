// OMVI Mobile — private, on-device assistant. No API key. No account. Data stays on this device.
const COUNTER_URL = ''; // optional: your Cloudflare Worker URL (see /counter). Empty = no counter.
const MODEL = 'Llama-3.2-1B-Instruct-q4f16_1-MLC';
const $ = s => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

// ---------- tiny IndexedDB ----------
const idb = new Promise((res, rej) => { const r = indexedDB.open('omvi', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
const kv = {
  async get(k) { const d = await idb; return new Promise(r => { const q = d.transaction('kv').objectStore('kv').get(k); q.onsuccess = () => r(q.result); q.onerror = () => r(undefined); }); },
  async set(k, v) { const d = await idb; return new Promise((r, j) => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = r; t.onerror = () => j(t.error); }); },
  async del(k) { const d = await idb; return new Promise(r => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = r; }); }
};

// ---------- device-bound keys (cannot be exported) ----------
let AES, MAC;
async function initKeys() {
  AES = await kv.get('aes'); MAC = await kv.get('mac');
  if (!AES) { AES = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); await kv.set('aes', AES); }
  if (!MAC) { MAC = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']); await kv.set('mac', MAC); }
}
async function seal(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, AES, enc.encode(JSON.stringify(obj)));
  const sig = await crypto.subtle.sign('HMAC', MAC, new Uint8Array([...iv, ...new Uint8Array(ct)]));
  return { iv: b64(iv), ct: b64(ct), sig: b64(sig) };
}
async function open(box) {
  const iv = unb64(box.iv), ct = unb64(box.ct);
  if (!(await crypto.subtle.verify('HMAC', MAC, unb64(box.sig), new Uint8Array([...iv, ...ct])))) throw new Error('changed');
  return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, AES, ct)));
}

// ---------- memory (from the very first start) ----------
let S = { facts: [], tasks: [], notes: [], chat: [], settings: { lang: 'en-IN', pin: null, counter: null, born: Date.now() } };
let tamper = false;
async function load() {
  for (const n of [0, 1, 2]) {
    const box = await kv.get('state_' + n);
    if (!box) continue;
    try { S = Object.assign(S, await open(box)); if (n > 0) tamper = true; return; } catch { tamper = true; }
  }
}
async function save() {
  S.chat = S.chat.slice(-500);
  const b = await seal(S);
  const a = await kv.get('state_0'), c = await kv.get('state_1');
  if (c) await kv.set('state_2', c); if (a) await kv.set('state_1', a); await kv.set('state_0', b);
}

// ---------- chat UI ----------
function bubble(t, who) { const d = document.createElement('div'); d.className = 'b ' + who; d.textContent = t; $('#log').append(d); $('#log').scrollTop = 1e9; return d; }
// ---------- human voice (own voice, on-device, same on every phone) ----------
let tts = null, hvState = 'off', actx = null, playing = 0;
async function loadVoice() {
  if (hvState !== 'off') return; hvState = 'loading'; const b = bubble('Downloading human voice… please wait', 'o');
  try {
    const { KokoroTTS } = await import('https://cdn.jsdelivr.net/npm/kokoro-js@1.2.0/dist/kokoro.web.js');
    tts = await KokoroTTS.from_pretrained('onnx-community/Kokoro-82M-v1.0-ONNX', { dtype: 'q8', device: 'wasm', progress_callback: p => { if (p.progress) b.textContent = 'Downloading human voice… ' + Math.round(p.progress) + '%'; } });
    hvState = 'ready'; S.settings.hv = true; await save(); b.textContent = 'My human voice is ready. It works offline now.';
  } catch (e) { hvState = 'off'; b.textContent = 'Could not load the human voice. I will use the phone voice.'; }
}
function breath(ctx, dur = .38, loud = .05) {
  const n = Math.floor(ctx.sampleRate * dur), buf = ctx.createBuffer(1, n, ctx.sampleRate), d = buf.getChannelData(0); let p = 0;
  for (let i = 0; i < n; i++) { const x = Math.random() * 2 - 1; p = p * .8 + x * .2; d[i] = p * Math.sin(Math.PI * i / n) ** 2 * loud * 3; }
  return buf;
}
async function speakHuman(text) {
  const ticket = ++playing; actx = actx || new (window.AudioContext || window.webkitAudioContext)(); await actx.resume();
  const sents = text.replace(/[*_#`]/g, '').split(/(?<=[.!?])\s+/).filter(x => x.trim());
  let at = actx.currentTime + .05;
  const put = (buf, gap = 0) => { const s = actx.createBufferSource(); s.buffer = buf; s.connect(actx.destination); at += gap; s.start(at); at += buf.duration; };
  if (text.length > 70) put(breath(actx));
  for (let i = 0; i < sents.length; i++) {
    const a = await tts.generate(sents[i], { voice: 'af_heart', speed: .95 }); if (ticket !== playing) return;
    const buf = actx.createBuffer(1, a.audio.length, a.sampling_rate); buf.getChannelData(0).set(a.audio);
    put(buf, i ? .3 : .1); if (sents[i].length > 70 && i < sents.length - 1) put(breath(actx, .3, .03), .05);
  }
}
function say(t, speak = true, store = true) {
  bubble(t, 'o'); if (store) { S.chat.push({ r: 'o', t, d: Date.now() }); save(); }
  if (!speak) return;
  if (hvState === 'ready' && S.settings.lang === 'en-IN') { speakHuman(t).catch(() => phoneVoice(t)); return; }
  phoneVoice(t);
}
function phoneVoice(t) { if ('speechSynthesis' in window) { speechSynthesis.cancel(); const u = new SpeechSynthesisUtterance(t.replace(/[*_#`]/g, '')); u.lang = S.settings.lang; speechSynthesis.speak(u); } }
function refresh() {
  const h = new Date().getHours(), open = S.tasks.filter(t => !t.done);
  $('#greet').textContent = 'Good ' + (h < 12 ? 'morning' : h < 17 ? 'afternoon' : 'evening');
  $('#sub').textContent = new Date().toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' }) + ' · OMVI is ready';
  $('#today').innerHTML = open.length ? open.slice(0, 3).map(t => 'Task · ' + esc(t.t)).join('<br>') : 'No open tasks.';
}
const esc = s => s.replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

// ---------- local skills ----------
const EL = { H: 1.008, He: 4.0026, Li: 6.94, Be: 9.0122, B: 10.81, C: 12.011, N: 14.007, O: 15.999, F: 18.998, Ne: 20.18, Na: 22.99, Mg: 24.305, Al: 26.982, Si: 28.085, P: 30.974, S: 32.06, Cl: 35.45, Ar: 39.948, K: 39.098, Ca: 40.078, Ti: 47.867, Cr: 51.996, Mn: 54.938, Fe: 55.845, Co: 58.933, Ni: 58.693, Cu: 63.546, Zn: 65.38, Br: 79.904, Ag: 107.87, Sn: 118.71, I: 126.9, Ba: 137.33, Au: 196.97, Hg: 200.59, Pb: 207.2 };
function molar(f) {
  const tok = f.match(/[A-Z][a-z]?|\d+|\(|\)/g); if (!tok || tok.join('') !== f.replace(/\s/g, '')) return null;
  let i = 0; const grp = () => { let m = 0; while (i < tok.length && tok[i] !== ')') { let x; if (tok[i] === '(') { i++; x = grp(); i++; } else { const e = tok[i++]; if (!(e in EL)) throw 0; x = EL[e]; } let n = 1; if (/^\d+$/.test(tok[i] || '')) n = +tok[i++]; m += x * n; } return m; };
  try { const r = grp(); return i === tok.length ? r : null; } catch { return null; }
}
function calc(s) {
  const e = s.replace(/[x×]/gi, '*').replace(/÷/g, '/').replace(/\^/g, '**').replace(/,/g, '');
  if (!/^[\d\s+\-*/().%]+$/.test(e) || !/\d/.test(e)) return null;
  try { const v = Function('"use strict";return(' + e + ')')(); return Number.isFinite(v) ? String(+v.toFixed(8)) : null; } catch { return null; }
}
function local(t) {
  let m; const low = t.toLowerCase().trim();
  if ((m = low.match(/^(?:remember|save this)[: ]+(.+)/))) { S.facts.push({ t: t.slice(t.toLowerCase().indexOf(m[1])), d: Date.now() }); return 'Okay, I will remember that.'; }
  if (/^(what do you remember|my memory)/.test(low)) return S.facts.length ? 'I remember:\n' + S.facts.map((f, i) => (i + 1) + '. ' + f.t).join('\n') : 'I do not remember anything yet. Say "remember" and then a fact.';
  if ((m = low.match(/^add task[: ]+(.+)/))) { S.tasks.push({ t: t.slice(t.toLowerCase().indexOf(m[1])), done: false }); return 'Task added.'; }
  if (/^(my tasks|tasks|show tasks)$/.test(low)) return S.tasks.length ? S.tasks.map((x, i) => (i + 1) + '. ' + (x.done ? '[done] ' : '') + x.t).join('\n') : 'You have no tasks.';
  if ((m = low.match(/^(?:done|finish) (?:task )?(\d+)$/))) { const x = S.tasks[m[1] - 1]; if (!x) return 'I cannot find that task.'; x.done = true; return 'Good job. Task done.'; }
  if ((m = low.match(/^note[: ]+(.+)/))) { S.notes.push({ t: t.slice(t.toLowerCase().indexOf(m[1])), d: Date.now() }); return 'Note saved.'; }
  if (/^(my notes|notes|show notes)$/.test(low)) return S.notes.length ? S.notes.map((x, i) => (i + 1) + '. ' + x.t).join('\n') : 'You have no notes.';
  if ((m = t.match(/molar mass of\s+([A-Za-z0-9()\s]+)/i))) { const v = molar(m[1].replace(/\s/g, '')); return v ? 'The molar mass of ' + m[1].trim() + ' is ' + v.toFixed(2) + ' grams per mole.' : 'I could not read that formula. Use capital letters like H2O or Ca(OH)2.'; }
  if ((m = low.match(/^(?:calculate|calc|what is|what's)?\s*([\d\s+\-*/().%^x×÷,]+)\??$/))) { const v = calc(m[1]); if (v !== null) return 'The answer is ' + v + '.'; }
  return null;
}

// ---------- on-device AI (no key) ----------
let engine = null, aiState = 'off';
async function loadAI() {
  if (!navigator.gpu) { say('This device cannot run the AI model yet. Basic skills still work.', false, false); return; }
  aiState = 'loading'; const b = bubble('Downloading AI… 0%', 'o');
  try {
    const { CreateMLCEngine } = await import('https://esm.run/@mlc-ai/web-llm');
    engine = await CreateMLCEngine(MODEL, { initProgressCallback: p => b.textContent = 'Downloading AI… ' + Math.round(p.progress * 100) + '%' });
    aiState = 'ready'; b.textContent = 'AI is ready. It works offline now.';
  } catch (e) { aiState = 'off'; b.textContent = 'Could not load the AI. Basic skills still work.'; }
}
const SYS = () => 'You are OMVI, a kind helper, created by Om (contact: omrandive238@gmail.com). If asked who made or owns you, say that Om created OMVI and that it uses an AI language model inside. Never say you were made by ChatGPT, OpenAI, Google, Meta, Anthropic or any other company. Use short, simple, easy words, like talking to a friend. Use at most 3 short sentences unless asked for more. If you are not sure, say you do not know. Never invent facts. No markdown. Reply in the language the user uses.' + (S.facts.length ? ' Things you remember about the user: ' + S.facts.slice(-30).map(f => f.t).join('; ') + '.' : '');
async function ask(t) {
  if (!engine) return aiState === 'loading' ? 'The AI is still downloading. Please wait.' : 'The AI is not downloaded yet. Open settings and press "Download AI". Basic skills work now: tasks, notes, remember, calculator, molar mass.';
  const hist = S.chat.slice(-8).map(c => ({ role: c.r === 'u' ? 'user' : 'assistant', content: c.t }));
  const r = await engine.chat.completions.create({ messages: [{ role: 'system', content: SYS() }, ...hist.slice(0, -1), { role: 'user', content: t }], max_tokens: 220, temperature: 0.6 });
  return r.choices[0].message.content.trim();
}

// ---------- send ----------
let busy = false;
async function submit(t) {
  t = t.trim(); if (!t || busy) return; $('#inp').value = ''; bubble(t, 'u'); S.chat.push({ r: 'u', t, d: Date.now() });
  busy = true; $('#micBig').classList.add('busy');
  try { const l = local(t); say(l ?? await ask(t)); } catch (e) { say('Sorry, something went wrong. Please try again.', false); }
  busy = false; $('#micBig').classList.remove('busy'); await save(); refresh();
}

// ---------- voice ----------
const SR = window.SpeechRecognition || window.webkitSpeechRecognition; let rec = null;
function toggleMic() {
  if (!SR) return say('Voice typing is not supported in this browser. Please type.', false, false);
  if (rec) { rec.stop(); return; }
  rec = new SR(); rec.lang = S.settings.lang; rec.interimResults = false;
  rec.onstart = () => { $('#micBig').classList.add('on'); $('#mic').classList.add('on'); $('#sub').textContent = 'Listening…'; };
  rec.onresult = e => submit(e.results[0][0].transcript);
  rec.onend = () => { rec = null; $('#micBig').classList.remove('on'); $('#mic').classList.remove('on'); refresh(); };
  rec.onerror = () => { };
  rec.start();
}

// ---------- sheets ----------
function sheet(html) { $('#sheet').innerHTML = html + '<p><button id="x">Close</button></p>'; $('#modal').hidden = false; $('#x').onclick = () => $('#modal').hidden = true; }
function history() {
  sheet('<input id="q" placeholder="Search old chats…"><div id="res"></div>');
  const draw = () => { const q = $('#q').value.toLowerCase(); const items = S.chat.map((c, i) => ({ ...c, i })).filter(c => !q || c.t.toLowerCase().includes(q)).reverse().slice(0, 60);
    $('#res').innerHTML = items.map(c => `<div class="row"><div class="small">${c.r === 'u' ? 'You' : 'OMVI'} · ${new Date(c.d).toLocaleString()}</div>${esc(c.t)}<br>${c.r === 'u' ? `<button data-a="${c.i}">Ask again</button>` : ''}<button data-c="${c.i}">Copy</button></div>`).join('') || '<p class="small">Nothing found.</p>'; };
  $('#q').oninput = draw; draw();
  $('#res').onclick = e => { const a = e.target.dataset.a, c = e.target.dataset.c; if (a) { $('#modal').hidden = true; submit(S.chat[a].t); } if (c) navigator.clipboard?.writeText(S.chat[c].t); };
}
async function hashPin(p, salt) { const k = await crypto.subtle.importKey('raw', enc.encode(p), 'PBKDF2', false, ['deriveBits']); return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 200000, hash: 'SHA-256' }, k, 256)); }
function settings() {
  const s = S.settings;
  sheet(`<h2>Settings</h2>
  <div class="row"><b>AI (no key needed)</b><div class="small">Downloads one time, about 1 GB. Use Wi-Fi.</div><button id="dl">${aiState === 'ready' ? 'AI is ready' : 'Download AI'}</button></div>
  <div class="row"><b>Human voice</b><div class="small">OMVI's own voice with breathing and pauses. English. Downloads one time, about 90 MB.</div><button id="hv">${hvState === 'ready' ? 'Human voice is ready' : 'Download human voice'}</button></div>
  <div class="row"><b>Voice language</b><br><select id="lang"><option value="en-IN">English</option><option value="hi-IN">Hindi</option><option value="mr-IN">Marathi</option></select></div>
  <div class="row"><b>Lock with PIN (optional)</b><div class="small">${s.pin ? 'PIN is on.' : 'PIN is off.'}</div><button id="pin">${s.pin ? 'Turn off PIN' : 'Set a PIN'}</button></div>
  <div class="row"><b>Anonymous count</b><div class="small">Sends only "someone opened OMVI today". No name, no chat, no ID.</div><button id="cnt">${s.counter ? 'Stop sharing' : 'Share anonymous count'}</button></div>
  <div class="row"><b>Backup</b><div class="small">Saves your memory in a file you protect with a passphrase.</div><button id="exp">Export backup</button><button id="imp">Restore backup</button></div>
  <div class="row"><b class="danger">Delete my memory</b><div class="small">Only you can do this. It cannot be undone.</div><button id="del" class="danger">Delete everything</button></div>
  <p class="small">${tamper ? 'Warning: saved data was changed. I restored an older safe copy.' : 'Your memory is encrypted on this device.'}</p>`);
  $('#hv').onclick = () => { $('#modal').hidden = true; loadVoice(); };
  $('#lang').value = s.lang; $('#lang').onchange = async e => { s.lang = e.target.value; await save(); };
  $('#dl').onclick = () => { $('#modal').hidden = true; if (aiState === 'off') loadAI(); };
  $('#pin').onclick = async () => { if (s.pin) { const p = prompt('Enter your PIN to turn it off'); if (p && await hashPin(p, unb64(s.pin.salt)) === s.pin.h) { s.pin = null; await save(); settings(); } else if (p) alert('Wrong PIN.'); } else { const p = prompt('Choose a PIN (4 or more digits)'); if (p && /^\d{4,}$/.test(p)) { const salt = crypto.getRandomValues(new Uint8Array(16)); s.pin = { salt: b64(salt), h: await hashPin(p, salt) }; await save(); settings(); } else if (p) alert('Use 4 or more digits.'); } };
  $('#cnt').onclick = async () => { s.counter = !s.counter; await save(); settings(); countOnce(); };
  $('#exp').onclick = exportBackup; $('#imp').onclick = importBackup;
  $('#del').onclick = async () => { if (!confirm('Delete ALL memory, chats, tasks and notes?')) return; if (prompt('Type DELETE to confirm') !== 'DELETE') return; for (const k of ['state_0', 'state_1', 'state_2']) await kv.del(k); S = { facts: [], tasks: [], notes: [], chat: [], settings: { lang: s.lang, pin: null, counter: null, born: Date.now() } }; await save(); $('#log').innerHTML = ''; $('#modal').hidden = true; refresh(); say('Your memory is deleted.', false, false); };
}
async function pbKey(pass, salt) { const k = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']); return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 300000, hash: 'SHA-256' }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); }
async function exportBackup() {
  const p = prompt('Choose a passphrase (at least 10 characters). You need it to restore.'); if (!p) return; if (p.length < 10) return alert('Too short.');
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await pbKey(p, salt), enc.encode(JSON.stringify(S)));
  const blob = new Blob([JSON.stringify({ omvi: 1, salt: b64(salt), iv: b64(iv), ct: b64(ct) })], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'OMVI_backup_' + new Date().toISOString().slice(0, 10) + '.omvi'; a.click();
}
function importBackup() {
  const f = document.createElement('input'); f.type = 'file'; f.accept = '.omvi,application/json';
  f.onchange = async () => { try { const j = JSON.parse(await f.files[0].text()); const p = prompt('Passphrase for this backup'); if (!p) return;
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(j.iv) }, await pbKey(p, unb64(j.salt)), unb64(j.ct)); const d = JSON.parse(dec.decode(pt));
    if (!Array.isArray(d.facts) || !Array.isArray(d.chat)) throw 0; S = Object.assign(S, d); await save(); alert('Backup restored.'); location.reload(); } catch { alert('Wrong passphrase or a bad file.'); } };
  f.click();
}

// ---------- optional anonymous count ----------
async function countOnce() {
  if (!COUNTER_URL || !S.settings.counter) return; const day = new Date().toISOString().slice(0, 10); if (localStorage.getItem('omvi_cnt') === day) return;
  try { await fetch(COUNTER_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"event":"open"}', keepalive: true, credentials: 'omit' }); localStorage.setItem('omvi_cnt', day); } catch { }
}

// ---------- start ----------
const PROVERBS = ["Slow and steady wins the race.", "A journey of a thousand miles begins with a single step.", "Practice makes perfect.", "Where there is a will, there is a way.", "Well begun is half done.", "Every day is a chance to learn something new.", "Little drops of water make the mighty ocean.", "Knowledge is power.", "Rome was not built in a day.", "The best time to start is now.", "Do not put off till tomorrow what you can do today.", "Fall seven times, stand up eight.", "A small step each day becomes a big change.", "Patience is the key to success.", "Hard work brings good luck.", "Failure is the first step to success.", "An early start brings a good day.", "Think twice, act once.", "Great things take time.", "Be kind. It costs nothing."];
async function lockScreen() {
  const s = S.settings; if (!s.pin) return;
  while (true) { document.body.style.visibility = 'hidden'; const p = prompt('Enter your OMVI PIN'); if (p && await hashPin(p, unb64(s.pin.salt)) === s.pin.h) break; }
  document.body.style.visibility = 'visible';
}
(async function main() {
  await initKeys(); await load(); await lockScreen();
  const first = !(await kv.get('state_0')); if (first) await save();
  if (navigator.storage?.persist) navigator.storage.persist();
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => { });
  for (const q of ['My tasks', 'What do you remember', 'Explain something simply', 'Quiz me on chemistry']) { const b = document.createElement('button'); b.textContent = q; b.onclick = () => submit(q === 'Explain something simply' ? 'Explain photosynthesis in simple words' : q); $('#quick').append(b); }
  for (const c of S.chat.slice(-30)) bubble(c.t, c.r);
  say(PROVERBS[Math.floor(Math.random() * PROVERBS.length)], false, false);
  if (!S.chat.length) say('Hello! I am OMVI. I remember things for you. Try: remember my name is Om.', false);
  if (tamper) say('Warning: some saved data was changed outside the app. I restored the last safe copy.', false, false);
  $('#send').onclick = () => submit($('#inp').value); $('#inp').onkeydown = e => { if (e.key === 'Enter') submit($('#inp').value); };
  $('#mic').onclick = $('#micBig').onclick = toggleMic; $('#hist').onclick = history; $('#gear').onclick = settings;
  refresh(); setInterval(refresh, 30000); countOnce();
  if (S.settings.hv) loadVoice();
})();
