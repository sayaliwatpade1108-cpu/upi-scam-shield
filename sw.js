/* Service worker: makes the app load with no internet (after first visit). */
const CACHE = 'upi-scam-shield-v1';
const SHELL = ['./', 'index.html', 'css/style.css', 'js/engine.js', 'js/app.js', 'manifest.webmanifest'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => Promise.allSettled(SHELL.map((u) => c.add(u)))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.hostname === 'www.gstatic.com') return; // never cache the internet probe
  const sameOrigin = url.origin === location.origin;
  const ocrAsset = /jsdelivr|tessdata|tesseract/i.test(url.hostname + url.pathname);
  if (!sameOrigin && !ocrAsset) return;
  e.respondWith(
    caches.match(req).then((hit) => {
      const net = fetch(req).then((res) => {
        if (res && (res.ok || res.type === 'opaque')) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
        return res;
      }).catch(() => hit);
      return hit || net; // cache first, network fills the cache
    })
  );
});
