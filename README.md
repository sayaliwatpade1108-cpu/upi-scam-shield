# UPI Scam Shield (VS Code website)

On-device AI website for UPI fraud and scam detection. No backend, no pip/npm install needed.

## Run in VS Code (easiest way)
1. Open the `upi-scam-shield` folder in VS Code (File > Open Folder).
2. Install the extension **Live Server** (by Ritwick Dey).
3. Right-click `index.html` > **Open with Live Server**. The site opens at http://127.0.0.1:5500.

### Alternative (no extension)
Open the VS Code terminal (Ctrl + `) and run:

    python -m http.server 8000

Then open http://localhost:8000 in Chrome / Edge.
(Double-clicking index.html also works, but the offline-cache feature needs http://localhost.)

## Offline mode
- Open the site once with internet. The service worker saves it, so it opens later with no internet.
- Detection (messages, links, UPI IDs, transactions, call scripts) always runs on the device.
- Needs internet: mic voice-to-text, and reading text from screenshots (first time).
- The top-right badge shows the real network state (Online / Weak / Offline), checked every 15 seconds.

## Files
- index.html - pages and layout
- css/style.css - design
- js/engine.js - AI engine (Naive Bayes text model, rules, URL/UPI checks, transaction model, risk engine)
- js/app.js - UI, network monitor, history, voice, OCR
- sw.js, manifest.webmanifest - offline support
