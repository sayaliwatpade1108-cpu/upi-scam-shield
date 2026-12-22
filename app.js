/* UPI Scam Shield - UI, network monitor, history, voice, OCR */
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const E = window.Engine;
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const lvlOf = (risk) => E.decide(risk);

  /* ============ Network monitor (real internet check) ============ */
  const Net = {
    state: 'checking', latency: null, timer: null,
    async probe() {
      if (!navigator.onLine) return this.set('offline');
      const ctl = new AbortController();
      const kill = setTimeout(() => ctl.abort(), 4000);
      const t0 = performance.now();
      try {
        await fetch('https://www.gstatic.com/generate_204?_=' + Date.now(), { mode: 'no-cors', cache: 'no-store', signal: ctl.signal });
        this.latency = Math.round(performance.now() - t0);
        this.set(this.latency > 1500 ? 'weak' : 'online');
      } catch (e) {
        this.latency = null;
        this.set('offline');
      } finally { clearTimeout(kill); }
    },
    set(s) {
      this.state = s;
      const el = $('net');
      el.className = 'net ' + s;
      const text = {
        online: `Online${this.latency ? ' · ' + this.latency + ' ms' : ''}`,
        weak: `Weak internet · ${this.latency} ms`,
        offline: 'Offline · on-device AI active',
        checking: 'Checking network…',
      }[s];
      $('netText').textContent = text;
      $('offlineBanner').hidden = s !== 'offline';
      document.dispatchEvent(new CustomEvent('netchange', { detail: s }));
    },
    get online() { return this.state === 'online' || this.state === 'weak'; },
    start() {
      this.probe();
      window.addEventListener('online', () => this.probe());
      window.addEventListener('offline', () => this.set('offline'));
      this.timer = setInterval(() => this.probe(), 15000);
    },
  };

  /* ============ History ============ */
  const HKEY = 'uss_history_v1';
  const History = {
    all() { try { return JSON.parse(localStorage.getItem(HKEY) || '[]'); } catch (e) { return []; } },
    add(type, input, risk) {
      const d = lvlOf(risk);
      const list = this.all();
      list.unshift({ t: Date.now(), type, input: String(input).slice(0, 80), risk: E.pct(risk), action: d.action, level: d.level });
      try { localStorage.setItem(HKEY, JSON.stringify(list.slice(0, 200))); } catch (e) { /* storage blocked: ignore */ }
    },
    clear() { try { localStorage.removeItem(HKEY); } catch (e) { /* ignore */ } },
  };
  function renderHistory() {
    const list = History.all();
    const c = (l) => list.filter((x) => x.level === l).length;
    $('stats').innerHTML = [['Total scans', list.length], ['High risk', c('HIGH')], ['Medium', c('MEDIUM')], ['Low', c('LOW')]]
      .map(([k, v]) => `<div class="stat"><b>${v}</b>${k}</div>`).join('');
    $('hTable').querySelector('tbody').innerHTML = list.length
      ? list.map((x) => `<tr><td>${new Date(x.t).toLocaleString()}</td><td>${esc(x.type)}</td><td>${esc(x.input)}</td><td>${x.risk}%</td><td class="r-${x.level === 'HIGH' ? 'high' : x.level === 'MEDIUM' ? 'mid' : 'low'}">${x.action}</td></tr>`).join('')
      : '<tr><td colspan="5" class="muted">No scans yet. Try Quick Scan.</td></tr>';
  }

  /* ============ Rendering ============ */
  const list = (a) => (a && a.length ? `<ul>${a.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : '<p class="muted">No warning signs found.</p>');

  function verdictHTML(risk, title, reasons, extraHTML) {
    const d = lvlOf(risk);
    const adv = E.advice(d.level);
    return `
      <div class="res">
        <div class="verdict ${d.cls}">
          <div class="gauge" style="--p:${E.pct(risk)}"><span>${E.pct(risk)}%</span></div>
          <div>
            <span class="badge">${d.level} RISK &middot; ${d.action}</span>
            <h3>${esc(title)}</h3>
            <p>${esc(adv.hi)}</p>
          </div>
        </div>
        <div class="card"><h4>Why the AI says this</h4>${list(reasons)}${extraHTML || ''}<h4>What to do now</h4>${list(adv.en)}</div>
      </div>`;
  }
  function linksTable(links) {
    if (!links || !links.length) return '';
    return `<h4>Links found</h4><div class="tablewrap"><table><thead><tr><th>Link</th><th>Risk</th><th>Reason</th></tr></thead><tbody>${links.map((l) => {
      const d = lvlOf(l.risk);
      return `<tr><td>${esc(l.url)}</td><td class="r-${d.cls}">${E.pct(l.risk)}%</td><td>${esc(l.reasons.join('; ') || 'Looks normal')}</td></tr>`;
    }).join('')}</tbody></table></div>`;
  }

  /* ============ Tabs ============ */
  function show(view) {
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + view));
    document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    if (view === 'history') renderHistory();
    window.scrollTo({ top: 0 });
  }
  $('tabs').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) show(b.dataset.view); });

  /* ============ Quick scan ============ */
  const UPI_ONLY = /^[\w.\-]{2,256}@[a-zA-Z][a-zA-Z0-9]{1,63}$/;
  const UPI_IN_TEXT = /\b[\w.\-]{2,}@[a-z][a-z0-9]{1,20}\b(?!\.)/gi;

  function quickScan() {
    const raw = $('qInput').value.trim();
    if (!raw) { $('qResult').innerHTML = '<div class="card muted">Paste a message, link or UPI ID first.</div>'; return; }
    let risk, title, reasons, extra = '', type;
    if (UPI_ONLY.test(raw)) {
      const r = E.analyzeUPI(raw); type = 'UPI ID'; risk = r.risk; reasons = r.reasons;
      title = r.valid ? `UPI ID check: ${r.id}` : 'Invalid UPI ID';
    } else if (/^\S+$/.test(raw) && (new RegExp(E.URL_RE.source, 'i')).test(raw)) {
      const r = E.analyzeLink(raw); type = 'Link'; risk = r.risk; reasons = r.reasons; title = `Link check: ${r.host}`;
    } else {
      const r = E.analyzeText(raw); type = 'Message'; risk = r.risk; reasons = [...r.signals];
      title = 'Message scan';
      extra = linksTable(r.links);
      const ids = (raw.match(UPI_IN_TEXT) || []).map(E.analyzeUPI).filter((x) => x.valid);
      if (ids.length) {
        const worst = Math.max(...ids.map((x) => x.risk));
        if (worst > 0.5) { risk = E.fuse([{ risk, weight: 1 }, { risk: worst, weight: 0.7 }]); }
        extra += `<h4>UPI IDs found</h4><div class="tablewrap"><table><thead><tr><th>UPI ID</th><th>Risk</th><th>Reason</th></tr></thead><tbody>${ids.map((x) => `<tr><td>${esc(x.id)}</td><td class="r-${lvlOf(x.risk).cls}">${E.pct(x.risk)}%</td><td>${esc(x.reasons.join('; ') || 'Looks normal')}</td></tr>`).join('')}</tbody></table></div>`;
      }
    }
    $('qResult').innerHTML = verdictHTML(risk, title, reasons, extra);
    History.add(type, raw, risk);
  }
  $('qScan').onclick = quickScan;
  $('qClear').onclick = () => { $('qInput').value = ''; $('qResult').innerHTML = ''; };
  $('qSamples').addEventListener('click', (e) => {
    const b = e.target.closest('.chip'); if (!b) return;
    $('qInput').value = b.dataset.s; quickScan();
  });

  /* ============ Transaction ============ */
  const PRESETS = {
    chai: { amount: 60, avg: 800, hr: 0, pin: 0, hour: 12, age: 900, type: 'merchant', nw: false, dev: false, loc: false, sms: '' },
    night: { amount: 25000, avg: 800, hr: 1, pin: 0, hour: 2, age: 900, type: 'collect', nw: true, dev: true, loc: false, sms: '' },
    sms: { amount: 60, avg: 800, hr: 0, pin: 0, hour: 12, age: 900, type: 'merchant', nw: false, dev: false, loc: false, sms: 'Your KYC is blocked. Update immediately at http://hdfc-kyc-verify.top or your account will be suspended' },
  };
  function fillTxn(p) {
    $('t_amount').value = p.amount; $('t_avg').value = p.avg; $('t_hr').value = p.hr; $('t_pin').value = p.pin;
    $('t_hour').value = p.hour; $('t_age').value = p.age; $('t_type').value = p.type;
    $('t_new').checked = p.nw; $('t_dev').checked = p.dev; $('t_loc').checked = p.loc; $('t_sms').value = p.sms;
  }
  $('view-txn').querySelector('.chips').addEventListener('click', (e) => {
    const b = e.target.closest('.chip'); if (!b) return;
    fillTxn(PRESETS[b.dataset.p]); $('txnForm').requestSubmit();
  });
  $('t_hour').value = new Date().getHours();
  $('txnForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const t = {
      amount: +$('t_amount').value, avg30: +$('t_avg').value, txnLastHour: +$('t_hr').value, failedPin: +$('t_pin').value,
      hour: +$('t_hour').value, accountAgeDays: +$('t_age').value, type: $('t_type').value,
      newPayee: $('t_new').checked, newDevice: $('t_dev').checked, locMismatch: $('t_loc').checked,
    };
    const tx = E.analyzeTransaction(t);
    const sms = $('t_sms').value.trim();
    const tr = sms ? E.analyzeText(sms) : null;
    const combined = tr ? E.combine(tx.risk, tr.risk) : tx.risk;
    const d = lvlOf(combined);
    const reasons = [...tx.reasons, ...(tr ? tr.signals.map((s) => 'Message: ' + s) : [])];
    let extra = `<h4>Risk engine</h4><div class="tablewrap"><table><thead><tr><th>Txn risk</th><th>Message scam</th><th>Combined</th><th>Decision</th></tr></thead><tbody><tr><td>${tx.risk.toFixed(2)}</td><td>${tr ? tr.risk.toFixed(2) : '-'}</td><td>${combined.toFixed(2)}</td><td class="r-${d.cls}">${d.level}: ${d.action.toLowerCase()}${d.level === 'HIGH' ? ' + step-up verification' : ''}</td></tr></tbody></table></div>`;
    if (tr) extra += linksTable(tr.links);
    if (d.level === 'HIGH') extra += '<p><b>Step-up verification:</b> delay the payment, ask the user to confirm on a trusted device and call back on the bank\'s official number.</p>';
    $('tResult').innerHTML = verdictHTML(combined, 'Transaction decision', reasons, extra);
    History.add('Transaction', `Rs ${t.amount} ${t.type}${sms ? ' + SMS' : ''}`, combined);
  });

  /* ============ Voice ============ */
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  let rec = null, listening = false;
  function setVoiceState(msg) { $('vState').textContent = msg; }
  function stopMic() { if (rec) { try { rec.stop(); } catch (e) { /* ignore */ } } listening = false; $('vMic').textContent = '\u{1F3A4} Start listening'; $('vMic').classList.remove('live'); }
  $('vMic').onclick = () => {
    if (listening) return stopMic();
    if (!SR) return setVoiceState('Voice-to-text is not supported in this browser. Use Chrome / Edge, or type the transcript.');
    if (!Net.online) return setVoiceState('Mic transcription needs internet. You are offline - please type what the caller said.');
    rec = new SR();
    rec.lang = $('vLang').value; rec.continuous = true; rec.interimResults = true;
    let finalText = $('vText').value;
    rec.onresult = (ev) => {
      let interim = '';
      for (let i = ev.resultIndex; i < ev.results.length; i++) {
        const tr = ev.results[i][0].transcript;
        if (ev.results[i].isFinal) finalText += (finalText ? ' ' : '') + tr; else interim += tr;
      }
      $('vText').value = (finalText + ' ' + interim).trim();
    };
    rec.onerror = (ev) => { setVoiceState('Mic error: ' + ev.error); stopMic(); };
    rec.onend = () => { if (listening) stopMic(); setVoiceState('Stopped.'); };
    rec.start(); listening = true; setVoiceState('Listening... keep the call on speaker.');
    $('vMic').textContent = '■ Stop'; $('vMic').classList.add('live');
  };
  document.addEventListener('netchange', () => { if (!Net.online && listening) { stopMic(); setVoiceState('Internet lost - mic stopped. You can type the transcript.'); } });
  $('vSample').onclick = () => {
    $('vText').value = 'Hello sir, this is SBI manager speaking. Your account will be blocked in 2 hours because KYC is pending. Stay on the line, do not disconnect. Install AnyDesk and share your OTP so we can verify.';
    scanCall();
  };
  function scanCall() {
    const txt = $('vText').value.trim();
    if (!txt) { $('vResult').innerHTML = '<div class="card muted">No transcript yet. Start the mic or type the call.</div>'; return; }
    const r = E.analyzeCall(txt);
    $('vResult').innerHTML = verdictHTML(r.risk, 'Call analysis', r.signals, linksTable(r.links));
    History.add('Voice call', txt, r.risk);
  }
  $('vScan').onclick = scanCall;

  /* ============ Multimodal ============ */
  let tesseractPromise = null;
  function loadTesseract() {
    if (window.Tesseract) return Promise.resolve(window.Tesseract);
    if (!tesseractPromise) {
      tesseractPromise = new Promise((res, rej) => {
        const s = document.createElement('script');
        s.src = 'https://cdn.jsdelivr.net/npm/tesseract.js@5.1.1/dist/tesseract.min.js';
        s.onload = () => res(window.Tesseract);
        s.onerror = () => { tesseractPromise = null; rej(new Error('OCR reader could not be downloaded')); };
        document.head.appendChild(s);
      });
    }
    return tesseractPromise;
  }
  async function ocr(file) {
    const T = await loadTesseract();
    $('m_ocrState').textContent = 'Reading text from image...';
    const { data } = await T.recognize(file, 'eng', { logger: (m) => { if (m.status === 'recognizing text') $('m_ocrState').textContent = `Reading image: ${Math.round(m.progress * 100)}%`; } });
    return data.text || '';
  }
  $('mScan').onclick = async () => {
    const parts = [];
    const text = $('m_text').value.trim(), link = $('m_link').value.trim(), upi = $('m_upi').value.trim(), call = $('m_call').value.trim();
    const file = $('m_img').files[0];
    let ocrNote = '';
    let ocrText = '';
    if (file) {
      if (!Net.online && !window.Tesseract) ocrNote = 'Screenshot skipped: the image reader needs internet the first time. Type the text instead.';
      else { try { ocrText = (await ocr(file)).trim(); ocrNote = ocrText ? 'Screenshot text read successfully.' : 'No readable text found in the image.'; } catch (e) { ocrNote = e.message + '. Type the text instead.'; } }
      $('m_ocrState').textContent = ocrNote;
    }
    const rows = [];
    const add = (name, found, risk, why) => { rows.push({ name, found, risk, why }); parts.push({ risk, weight: 0.95 }); };
    if (text) { const r = E.analyzeText(text); add('Message text', text.slice(0, 60), r.risk, r.signals[0] || 'No warning signs'); }
    if (ocrText) { const r = E.analyzeText(ocrText); add('Screenshot (OCR)', ocrText.replace(/\s+/g, ' ').slice(0, 60), r.risk, r.signals[0] || 'No warning signs'); }
    if (link) { const r = E.analyzeLink(link); add('Link', link.slice(0, 60), r.risk, r.reasons[0] || 'Looks normal'); }
    if (upi) { const r = E.analyzeUPI(upi); add('UPI ID', upi, r.risk, r.reasons[0] || 'Looks normal'); }
    if (call) { const r = E.analyzeCall(call); add('Call transcript', call.slice(0, 60), r.risk, r.signals[0] || 'No warning signs'); }
    if (!rows.length) { $('mResult').innerHTML = `<div class="card muted">${esc(ocrNote || 'Give at least one input.')}</div>`; return; }
    // ignore near-zero modalities so many harmless inputs don't inflate the score
    const fused = E.fuse(parts.map((p) => ({ risk: p.risk < 0.25 ? 0 : p.risk, weight: p.weight })));
    const all = Math.max(fused, ...rows.map((r) => r.risk));
    const d = lvlOf(all);
    const table = `<h4>Per-modality results</h4><div class="tablewrap"><table><thead><tr><th>Input</th><th>Content</th><th>Risk</th><th>Main signal</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${esc(r.name)}</td><td>${esc(r.found)}</td><td class="r-${lvlOf(r.risk).cls}">${E.pct(r.risk)}%</td><td>${esc(r.why)}</td></tr>`).join('')}<tr><td><b>Fused verdict</b></td><td></td><td class="r-${d.cls}"><b>${E.pct(all)}%</b></td><td>${d.level}: ${d.action.toLowerCase()}</td></tr></tbody></table></div>${ocrNote ? `<p class="muted">${esc(ocrNote)}</p>` : ''}`;
    const reasons = rows.filter((r) => r.risk >= 0.35).map((r) => `${r.name}: ${r.why}`);
    $('mResult').innerHTML = verdictHTML(all, 'Multimodal verdict', reasons, table);
    History.add('Multimodal', rows.map((r) => r.name).join(' + '), all);
  };

  /* ============ Help / complaint ============ */
  $('cMake').onclick = () => {
    const v = (id) => $(id).value.trim() || '__________';
    const when = $('c_when').value ? new Date($('c_when').value).toLocaleString() : '__________';
    const txt =
`To,
The Officer, National Cyber Crime Reporting Portal (cybercrime.gov.in) / Cyber Cell

Subject: Complaint regarding UPI / online financial fraud

I, ${v('c_name')}, wish to report an online financial fraud.

Date & time of incident : ${when}
Amount lost             : Rs ${v('c_amt')}
Fraudster UPI ID/phone  : ${v('c_who')}
Transaction / UTR no.   : ${v('c_utr')}
My bank                 : ${v('c_bank')}

Details of the incident:
${v('c_what')}

I have informed my bank and request that the transaction be flagged, the beneficiary account be frozen and appropriate action be taken. Screenshots and transaction proof are attached.

Yours sincerely,
${v('c_name')}`;
    $('c_out').value = txt;
    try { localStorage.setItem('uss_complaint_v1', txt); } catch (e) { /* ignore */ }
  };
  $('cCopy').onclick = async () => {
    const o = $('c_out'); if (!o.value) return;
    try { await navigator.clipboard.writeText(o.value); $('cCopy').textContent = 'Copied!'; } catch (e) { o.select(); document.execCommand('copy'); $('cCopy').textContent = 'Copied!'; }
    setTimeout(() => ($('cCopy').textContent = 'Copy'), 1500);
  };
  try { const saved = localStorage.getItem('uss_complaint_v1'); if (saved) $('c_out').value = saved; } catch (e) { /* ignore */ }

  /* ============ History buttons ============ */
  $('hClear').onclick = () => { History.clear(); renderHistory(); };
  $('hCsv').onclick = () => {
    const rows = [['time', 'type', 'input', 'risk_percent', 'decision'], ...History.all().map((x) => [new Date(x.t).toISOString(), x.type, x.input.replace(/"/g, '""'), x.risk, x.action])];
    const csv = rows.map((r) => r.map((c) => `"${c}"`).join(',')).join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' })); a.download = 'scan-history.csv'; a.click();
  };

  $('modelInfo').textContent = `On-device model: ${E.modelInfo.samples} training messages, ${E.modelInfo.vocab} words learned, ${E.modelInfo.rules} India-specific scam rules.`;

  /* ============ Start ============ */
  Net.start();
  if ('serviceWorker' in navigator && /^https?:$/.test(location.protocol)) {
    navigator.serviceWorker.register('sw.js').catch(() => { /* offline cache is optional */ });
  }
  window.__app = { Net, History }; // handy for debugging in DevTools
})();
