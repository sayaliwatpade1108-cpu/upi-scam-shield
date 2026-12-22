/* =========================================================
   UPI Scam Shield - on-device detection engine
   Everything here runs in the browser. No server, no internet.
   - Transaction risk  : logistic scoring on the same 14 signals as the PPT
   - Text scam model   : trained Naive Bayes (in-browser) + India-specific scam rules
   - Link checker      : URL heuristics (brand look-alikes, shorteners, IP hosts...)
   - UPI ID checker    : handle + pattern heuristics
   - Call analyzer     : scam-call script rules on a transcript
   - Risk engine       : merges signals, a scam message can only RAISE risk
   NOTE: weights are hand-set / demo-scale, not trained on real bank data.
   ========================================================= */
(function (global) {
  'use strict';

  const sigmoid = (z) => 1 / (1 + Math.exp(-z));
  const clamp = (x, a, b) => Math.max(a, Math.min(b, x));
  const pct = (p) => Math.round(p * 100);

  /* ---------- Decision ---------- */
  function decide(risk) {
    if (risk >= 0.65) return { level: 'HIGH', action: 'BLOCK', hi: 'रोकें / Block', cls: 'high' };
    if (risk >= 0.35) return { level: 'MEDIUM', action: 'WARN', hi: 'सावधान / Warn', cls: 'mid' };
    return { level: 'LOW', action: 'ALLOW', hi: 'सुरक्षित / Allow', cls: 'low' };
  }

  /* ---------- 1. Transaction risk ---------- */
  // t: {amount, avg30, newPayee, txnLastHour, failedPin, hour, newDevice, locMismatch, accountAgeDays, type}
  function analyzeTransaction(t) {
    const reasons = [];
    let z = -3.4;
    const add = (w, text) => { z += w; reasons.push({ w, text }); };

    const avg = Math.max(1, Number(t.avg30) || 1);
    const amount = Math.max(0, Number(t.amount) || 0);
    const ratio = amount / avg;

    if (ratio >= 8) add(2.0, `Amount is ${ratio.toFixed(1)}x your 30-day average`);
    else if (ratio >= 3) add(1.2, `Amount is ${ratio.toFixed(1)}x your 30-day average`);
    if (amount >= 50000) add(1.2, `Very large amount (Rs ${amount.toLocaleString('en-IN')})`);
    else if (amount >= 20000) add(0.8, `Large amount (Rs ${amount.toLocaleString('en-IN')})`);
    if (t.newPayee) add(1.0, 'Payee is new (never paid before)');
    if (t.txnLastHour >= 6) add(1.4, `${t.txnLastHour} payments in the last hour`);
    else if (t.txnLastHour >= 3) add(0.8, `${t.txnLastHour} payments in the last hour`);
    if (t.failedPin >= 2) add(0.9, `${t.failedPin} wrong UPI PIN attempts`);
    if (t.hour >= 0 && t.hour <= 5) add(1.0, `Late-night payment (${String(t.hour).padStart(2, '0')}:00)`);
    if (t.newDevice) add(1.1, 'Payment from a new / unrecognised device');
    if (t.locMismatch) add(0.9, 'Location does not match your usual location');
    if (t.accountAgeDays < 30) add(0.7, `Account is only ${t.accountAgeDays} days old`);
    if (t.type === 'collect') add(1.3, 'This is a COLLECT request (you are asked to pay)');
    else if (t.type === 'p2p') add(0.2, 'Person-to-person transfer');

    const risk = sigmoid(z);
    reasons.sort((a, b) => b.w - a.w);
    return { risk, reasons: reasons.map((r) => r.text), ratio };
  }

  /* ---------- 2. Text model: Naive Bayes trained in the browser ---------- */
  const SCAM_CORPUS = [
    'Dear customer your KYC is expired. Update now at http://sbi-kyc-update.xyz or account will be blocked',
    'Congratulations you won lottery of Rs 25 lakh. Pay processing fee to claim your prize',
    'Share your OTP immediately to receive refund of Rs 4999',
    'Your electricity will be disconnected tonight. Call this number urgently and pay bill',
    'Approve the collect request on your UPI app to receive money. Enter your UPI PIN',
    'Install AnyDesk so our executive can fix your payment problem',
    'Work from home part time job earn Rs 5000 daily just like and subscribe videos',
    'Your bank account is suspended. Click link to verify PAN and Aadhaar within 24 hours',
    'Aapka KYC expire ho gaya hai abhi update kare warna account band ho jayega',
    'Aapne lucky draw jeeta hai inaam paane ke liye fee bheje',
    'Apna OTP bataye refund ke liye turant',
    'Customs officer here your parcel has illegal items. Pay fine to avoid arrest',
    'Mummy I am in accident need money urgently send on this UPI do not tell papa',
    'Cashback of Rs 2000 waiting. Click bit.ly/claim-now and enter PIN to receive',
    'Your Paytm KYC pending. Download QuickSupport app to complete verification now',
    'RBI alert: your account is frozen. Share card number and CVV to unfreeze',
    'Income tax refund approved. Click the link and enter bank details to receive amount',
    'Digital arrest: you are under CBI investigation stay on video call and transfer money for verification',
    'Credit card limit increase free. Share OTP sent to your phone now',
    'Dear user your SIM will be blocked in 2 hours complete KYC at link',
    'Loan approved instantly no documents pay Rs 2000 registration fee first',
    'Refund pending customer care helpline call now to get your money back',
    'Scan this QR code to receive your payment of Rs 8000',
    'Aapka bijli connection aaj raat kat jayega turant is number par call kare',
    'Kisi ko mat batana, abhi paisa bhejo, emergency hai',
  ];
  const HAM_CORPUS = [
    'Rs 450.00 debited from A/c XX4321 on 20-10-26 UPI Ref 6543210. Not you? Call bank helpline',
    'Your OTP for login is 482913. Do not share it with anyone. Valid for 10 minutes',
    'Rs 1200 credited to your account XX1234 via UPI from RAHUL. Balance Rs 15200',
    'Your order has been shipped and will arrive on Friday. Track in the app',
    'Hi, are we still meeting for lunch tomorrow at 1pm?',
    'Your electricity bill of Rs 842 is generated. Due date 25 Oct. Pay in the official app',
    'Thanks for shopping with us. Your invoice is attached',
    'Mom: please buy milk and bread on the way home',
    'Reminder: your appointment is scheduled for Monday 10 am',
    'Your monthly statement is ready. Login to the net banking portal to view it',
    'Payment of Rs 60 to Chai Point successful. UPI Ref 998877',
    'Happy birthday! Have a great day, party at my place on Saturday',
    'Your recharge of Rs 299 is successful. Validity 28 days',
    'Meeting moved to 4 pm, please join the call link I shared on calendar',
    'Class notes uploaded, please check the shared drive before the exam',
    'Aaj shaam ko cricket khelne chalte hai kya',
    'Bhai kal college jaana hai kya, notes bhej dena',
    'Your cab is arriving in 3 minutes. Driver name Suresh',
    'Rs 2500 paid to Mehta Medical via UPI. Ref 112233. Thank you',
    'Your Swiggy order is out for delivery',
    'Rent for October transferred. Please confirm receipt',
    'Package delivered to your doorstep. Rate your delivery experience',
    'Dad: reached home safely, call me when you are free',
    'Your debit card ending 4455 was used for Rs 780 at Big Bazaar',
    'Assignment submission deadline is Friday, upload on the college portal',
  ];

  function normalise(text) {
    return String(text)
      .toLowerCase()
      .replace(/https?:\/\/\S+|www\.\S+|\b[\w-]+\.(com|in|xyz|top|net|org|co|click|online|site|live|icu|vip)\b\S*/g, ' url ')
      .replace(/\b[xX*]{2,}\d*\b/g, ' xx ')
      .replace(/\d+/g, ' num ')
      .replace(/[^a-zऀ-ॿ\s]/g, ' ');
  }
  const tokenize = (t) => normalise(t).split(/\s+/).filter((w) => w.length > 1);

  const NB = (function train() {
    const counts = { s: new Map(), h: new Map() };
    let totS = 0, totH = 0;
    const vocab = new Set();
    SCAM_CORPUS.forEach((m) => tokenize(m).forEach((w) => { counts.s.set(w, (counts.s.get(w) || 0) + 1); totS++; vocab.add(w); }));
    HAM_CORPUS.forEach((m) => tokenize(m).forEach((w) => { counts.h.set(w, (counts.h.get(w) || 0) + 1); totH++; vocab.add(w); }));
    const V = vocab.size;
    function llr(w) {
      const ps = ((counts.s.get(w) || 0) + 1) / (totS + V);
      const ph = ((counts.h.get(w) || 0) + 1) / (totH + V);
      return Math.log(ps / ph);
    }
    function score(text) {
      const toks = tokenize(text).filter((w) => vocab.has(w));
      if (!toks.length) return { norm: 0, prob: 0.5, top: [] };
      let sum = 0;
      const contrib = new Map();
      toks.forEach((w) => { const l = llr(w); sum += l; contrib.set(w, l); });
      const norm = sum / Math.sqrt(toks.length + 1);
      const top = [...contrib.entries()].filter(([, l]) => l > 1).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([w]) => w);
      return { norm, prob: sigmoid(norm), top };
    }
    return { score, size: SCAM_CORPUS.length + HAM_CORPUS.length, vocab: V };
  })();

  /* ---------- Rule patterns (English + Hinglish + Hindi) ---------- */
  const RULES = [
    { id: 'otp', w: 2.2, re: /\b(share|send|tell|give|bata\w*|bhej\w*|de\s?do|dijiye)\s+(me |us |the )?(your |apna |apka |aapka )?(otp|upi ?pin|pin|cvv|password|card number)/i, text: 'Asks you to share OTP / PIN / CVV - banks NEVER ask this' },
    { id: 'kyc', w: 1.6, re: /(kyc|pan|aadhaar|aadhar).{0,40}(update|expire|verify|blocked|suspend|pending|band)|(account|sim|card).{0,25}(block|suspend|freez|frozen|band)/i, text: 'Fake KYC / account-blocked threat' },
    { id: 'urgency', w: 1.0, re: /\b(urgent\w*|immediate\w*|within \d+ ?(hours?|hrs|minutes?|mins?)|last chance|right now|abhi|turant|jaldi|expire\w*|tonight|aaj raat)\b/i, text: 'Creates false urgency / time pressure' },
    { id: 'prize', w: 1.6, re: /(lottery|lucky draw|you (have )?won|congratulations|prize|jeet\w*|inaam|cashback of|reward point)/i, text: 'Prize / lottery / cashback bait' },
    { id: 'collect', w: 2.7, re: /(collect request|approve|accept|scan).{0,90}(receive|refund|get money|paisa|credit|payment)|(enter|type|put).{0,15}(upi ?)?pin.{0,40}(receive|refund|get)|to receive (money|payment|refund).{0,30}(pin|approve|scan)/i, text: 'Tricks you into approving a collect request / scanning QR to "receive" money (receiving never needs PIN)' },
    { id: 'remote', w: 2.5, re: /(anydesk|teamviewer|quick ?support|rustdesk|alpemix|screen ?shar)/i, text: 'Asks you to install a remote-access app' },
    { id: 'refund', w: 1.0, re: /(refund|customer care|helpline).{0,40}(call|whatsapp|link|click)/i, text: 'Refund / customer-care call-back bait' },
    { id: 'job', w: 1.4, re: /(work from home|part[- ]time job|earn (rs\.?|inr|₹)? ?\d+|like (and )?subscribe|task based)/i, text: 'Fake work-from-home / task job offer' },
    { id: 'fee', w: 1.4, re: /(processing fee|registration fee|advance (fee|payment)|security deposit|release fee|claim fee)/i, text: 'Asks for an upfront fee' },
    { id: 'bijli', w: 1.6, re: /(electricity|bijli|power).{0,40}(disconnect|cut|kat\b|kat jayega)/i, text: 'Fake electricity-disconnection threat' },
    { id: 'arrest', w: 2.2, re: /(rbi|police|cbi|customs|trai|income tax|ed officer|narcotics|courier|fedex).{0,60}(arrest|case|parcel|illegal|fir|warrant|investigation|fine)|digital arrest/i, text: 'Authority impersonation / "digital arrest" threat' },
    { id: 'secret', w: 1.2, re: /(don'?t tell|do not tell|kisi ko mat|secret|confidential|mat batana)/i, text: 'Asks you to keep it secret' },
    { id: 'family', w: 1.2, re: /(accident|hospital|emergency|mummy|papa|beta|bhai|friend).{0,50}(money|paisa|send|transfer|bhejo|upi)/i, text: 'Family-emergency money request (common voice-clone / hacked-account scam)' },
    { id: 'money', w: 0.8, re: /(send|transfer|pay|bhej\w*)\s.{0,20}(rs\.?|₹|inr)\s?\d+/i, text: 'Asks you to send a specific amount' },
    { id: 'hindi', w: 1.5, re: /(तुरंत|ओटीपी|केवाईसी|लॉटरी|इनाम|खाता बंद|ब्लॉक|पिन बताएं|रिफंड)/, text: 'Scam keywords in Hindi' },
  ];

  // Remove "do not share OTP"-style warnings so genuine OTP SMS don't trigger the OTP rule.
  function stripWarnings(t) {
    return t.replace(/\b(do not|don'?t|never|kabhi na|mat)\s+(share|tell|disclose|give|batana|bataye|bataiye)[^.!\n]*/gi, ' ');
  }

  const URL_RE = /(https?:\/\/[^\s"'<>]+|www\.[^\s"'<>]+|\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|t\.co|goo\.gl|wa\.me)\/[^\s"'<>]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:xyz|top|click|online|site|live|icu|vip|work|buzz|cfd|link|info)\b[^\s"'<>]*)/gi;

  function analyzeText(text) {
    const clean = stripWarnings(String(text || ''));
    const signals = [];
    let z = -2.3;
    RULES.forEach((r) => {
      if (r.re.test(clean)) { z += r.w; signals.push({ w: r.w, text: r.text }); }
    });
    const links = (String(text).match(URL_RE) || []).map((u) => u.replace(/[.,;)]+$/, ''));
    const linkResults = links.map(analyzeLink);
    const worst = linkResults.reduce((m, l) => Math.max(m, l.risk), 0);
    if (worst >= 0.5) { z += 1.5 * worst; signals.push({ w: 1.5 * worst, text: `Contains a risky link (${pct(worst)}% risk)` }); }
    const nb = NB.score(text);
    z += 0.8 * clamp(nb.norm, -2, 2);
    if (nb.top.length && nb.norm > 0.8) signals.push({ w: 0.5, text: `AI text model flagged words: ${nb.top.join(', ')}` });
    signals.sort((a, b) => b.w - a.w);
    return { risk: sigmoid(z), signals: signals.map((s) => s.text), links: linkResults, nb };
  }

  /* ---------- 3. Link analysis ---------- */
  const OFFICIAL = {
    paytm: ['paytm.com', 'paytm.in'], phonepe: ['phonepe.com'], gpay: ['pay.google.com', 'google.com'], google: ['google.com', 'google.co.in', 'gstatic.com'],
    sbi: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com', 'sbicard.com', 'sbi.bank.in'], hdfc: ['hdfcbank.com', 'hdfc.com'], icici: ['icicibank.com', 'icicilombard.com'],
    axis: ['axisbank.com'], npci: ['npci.org.in'], bhim: ['bhimupi.org.in', 'npci.org.in'], upi: ['npci.org.in', 'bhimupi.org.in'],
    amazon: ['amazon.in', 'amazon.com'], flipkart: ['flipkart.com'], kotak: ['kotak.com'], pnb: ['pnbindia.in'], rbi: ['rbi.org.in'], irctc: ['irctc.co.in'], jio: ['jio.com'], airtel: ['airtel.in'],
  };
  const SHORTENERS = ['bit.ly', 'tinyurl.com', 'cutt.ly', 'rb.gy', 'is.gd', 't.co', 'goo.gl', 'shorturl.at', 'tiny.cc', 'ow.ly'];
  const BAD_TLD = ['xyz', 'top', 'click', 'online', 'site', 'live', 'icu', 'vip', 'work', 'buzz', 'cfd', 'link', 'info', 'monster', 'rest'];

  function analyzeLink(raw) {
    const reasons = [];
    let z = -2.2;
    const add = (w, t) => { z += w; reasons.push(t); };
    let url = String(raw).trim();
    let u;
    try { u = new URL(/^[a-z]+:\/\//i.test(url) ? url : 'http://' + url); } catch (e) { return { url, risk: 0.5, reasons: ['Not a valid link'], host: '' }; }
    const host = u.hostname.toLowerCase();
    const parts = host.split('.');
    const tld = parts[parts.length - 1];
    const reg = parts.slice(-2).join('.');
    const reg3 = parts.slice(-3).join('.');

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add(2.2, 'Uses a raw IP address instead of a domain');
    if (SHORTENERS.includes(reg)) add(1.2, 'Shortened link hides the real destination');
    if (/@/.test(url.replace(/^https?:\/\//, '').split('/')[0])) add(1.5, 'Contains "@" trick to fake the domain');
    if (u.protocol === 'http:') add(0.8, 'Not HTTPS (not encrypted)');
    if (host.includes('xn--')) add(1.5, 'Punycode look-alike characters in domain');
    if ((host.match(/-/g) || []).length >= 2) add(0.8, 'Many hyphens in the domain');
    if ((host.match(/\d/g) || []).length >= 3) add(0.6, 'Many digits in the domain');
    if (BAD_TLD.includes(tld)) add(1.0, `Suspicious domain ending (.${tld})`);
    if (parts.length >= 5) add(0.7, 'Too many sub-domains');
    if (/(login|verify|kyc|update|secure|reward|claim|refund|otp|bonus|prize)/i.test(u.pathname + u.search + host)) add(0.8, 'Words like login / verify / kyc / claim in the link');
    if (url.length > 75) add(0.5, 'Unusually long link');

    const leet = host.replace(/0/g, 'o').replace(/1/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/\$/g, 's');
    for (const [brand, domains] of Object.entries(OFFICIAL)) {
      if (leet.includes(brand)) {
        const ok = domains.some((d) => host === d || host.endsWith('.' + d));
        if (!ok) { add(2.2, `Pretends to be "${brand}" but the real domain is ${reg}`); break; }
      }
    }
    return { url, host, risk: sigmoid(z), reasons };
  }

  /* ---------- 4. UPI ID analysis ---------- */
  const KNOWN_HANDLES = ['ybl', 'ibl', 'axl', 'oksbi', 'okaxis', 'okhdfcbank', 'okicici', 'paytm', 'upi', 'apl', 'sbi', 'hdfcbank', 'icici', 'axisbank', 'pnb', 'boi', 'cnrb', 'barodampay', 'fbl', 'ikwik', 'freecharge', 'airtel', 'jio', 'postbank', 'kotak', 'yesbank', 'yapl', 'idfcbank', 'indus', 'federal', 'rbl', 'aubank', 'slice', 'jupiter', 'fam', 'ezetap', 'unionbank', 'uboi', 'okbizaxis', 'pthdfc', 'ptsbi', 'ptyes', 'pingpay', 'waicici', 'wahdfcbank', 'waaxis', 'wasbi', 'abfspay', 'sliceaxis', 'naviaxis', 'timecosmos', 'ratn', 'mahb', 'cmsidfc', 'dbs', 'ubi', 'ucobank', 'tbsbl', 'psb', 'equitas', 'hsbc', 'sc', 'centralbank', 'iob', 'kvb', 'kbl', 'sib', 'dlb', 'dcb', 'cub', 'bandhan', 'ikwik'];
  const BAIT_WORDS = /(refund|support|helpdesk|customercare|care|reward|kyc|lottery|winner|official|bank|cashback|verify|claim|prize|agent|service|loan|insurance)/i;

  function analyzeUPI(id) {
    const reasons = [];
    let z = -2.0;
    const add = (w, t) => { z += w; reasons.push(t); };
    const s = String(id).trim();
    const m = /^([\w.\-]{2,256})@([a-zA-Z][a-zA-Z0-9]{1,63})$/.exec(s);
    if (!m) return { id: s, valid: false, risk: 0.6, reasons: ['Not a valid UPI ID format (should look like name@bank)'] };
    const [, user, handle] = m;
    if (!KNOWN_HANDLES.includes(handle.toLowerCase())) add(1.5, `Unknown UPI handle "@${handle}" (not a common bank/app handle)`);
    if (BAIT_WORDS.test(user)) add(1.8, 'ID contains bait words like refund / support / reward / kyc');
    if ((user.match(/\d/g) || []).length >= 6 && !/^\d{10}$/.test(user)) add(0.8, 'Random-looking long number in ID');
    if (/(.)\1{4,}/.test(user)) add(0.6, 'Repeated characters in ID');
    if (user.length > 25) add(0.6, 'Unusually long ID');
    return { id: s, valid: true, user, handle, risk: sigmoid(z), reasons };
  }

  /* ---------- 5. Voice / call transcript ---------- */
  const CALL_RULES = [
    { w: 1.8, re: /(this is|i am|main).{0,25}(bank|rbi|police|cbi|customs|trai|income tax|officer|manager|executive|sbi|hdfc|icici)/i, text: 'Caller claims to be a bank / police / government official' },
    { w: 1.6, re: /(stay on (the )?line|don'?t (disconnect|cut)|do not (disconnect|cut)|line pe bane|call mat kaat)/i, text: 'Tells you not to hang up (keeps you isolated)' },
    { w: 2.0, re: /(video call|skype|whatsapp video).{0,60}(arrest|verification|investigation|statement)|digital arrest/i, text: 'Digital-arrest video call script' },
    { w: 1.6, re: /(your|aapke?).{0,20}(son|daughter|beta|beti|husband|wife|relative|bhai).{0,50}(arrest|accident|custody|hospital|kidnap)/i, text: 'Claims a relative is in trouble (voice-clone / emergency scam)' },
    { w: 1.4, re: /(it'?s me|main hu|pehchana|guess who|recognise my voice).{0,60}(money|paisa|urgent|help|send|bhej)/i, text: 'Familiar-voice request for money (possible AI voice clone)' },
    { w: 1.0, re: /(new number|phone (is )?(lost|broken|kharab)|number change).{0,60}(money|upi|paisa|send|bhej)/i, text: 'New-number story followed by money request' },
    { w: 1.2, re: /(sim|number|account|card).{0,30}(will be|ho jayega|hoga).{0,20}(block|band|deactivat)/i, text: 'Threat that SIM / account will be blocked' },
  ];

  function analyzeCall(transcript) {
    const base = analyzeText(transcript);
    const r0 = clamp(base.risk, 0.001, 0.999);
    let z = Math.log(r0 / (1 - r0)); // start from the text risk in logit space
    const sig = [...base.signals];
    CALL_RULES.forEach((r) => { if (r.re.test(transcript)) { z += r.w; sig.push(r.text); } });
    return { risk: sigmoid(z), signals: [...new Set(sig)], links: base.links };
  }

  /* ---------- 6. Risk engine: transaction + message ---------- */
  // A scam message can only raise the risk, never lower it.
  function combine(txnRisk, textRisk) {
    return clamp(txnRisk + (1 - txnRisk) * textRisk * 0.6, 0, 1);
  }

  // Merge several independent signals (multimodal): noisy-OR with weights.
  function fuse(list) {
    // list: [{name, risk, weight}] -> risk = 1 - Π(1 - w*risk)
    let keep = 1;
    list.forEach((x) => { keep *= 1 - clamp(x.risk * (x.weight == null ? 1 : x.weight), 0, 0.98); });
    return 1 - keep;
  }

  /* ---------- Advice ---------- */
  function advice(level, kind) {
    const A = {
      HIGH: {
        en: ['Do NOT pay, click, call back or share any OTP / PIN.', 'Block the sender and report it on 1930 (National Cyber Crime Helpline) or cybercrime.gov.in.', 'If money is already sent, call 1930 within the first hour - it is the golden hour.'],
        hi: 'यह धोखाधड़ी लग रही है। पैसे न भेजें, OTP/PIN किसी को न बताएं, तुरंत 1930 पर कॉल करें।',
      },
      MEDIUM: {
        en: ['Pause. Verify using the official app or the number printed on your card/passbook.', 'Never use phone numbers or links given inside the message.', 'Ask a family member before paying anything under pressure.'],
        hi: 'रुकिए! पहले आधिकारिक ऐप या बैंक के असली नंबर से जांच करें।',
      },
      LOW: {
        en: ['No strong scam signs found, but stay alert.', 'Remember: you never enter UPI PIN to RECEIVE money.', 'Re-check the payee name before you press Pay.'],
        hi: 'अभी कोई बड़ा खतरा नहीं दिखा, फिर भी सावधान रहें। पैसे लेने के लिए PIN कभी नहीं डालना पड़ता।',
      },
    };
    return A[level];
  }

  global.Engine = {
    analyzeTransaction, analyzeText, analyzeLink, analyzeUPI, analyzeCall, combine, fuse, decide, advice, pct,
    URL_RE, modelInfo: { samples: NB.size, vocab: NB.vocab, rules: RULES.length + CALL_RULES.length },
  };
})(window);
