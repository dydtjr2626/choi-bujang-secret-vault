// 오프라인 안내만 저장한다. 메모·로그인 응답(/api/*)은 저장하지 않는다.
const CACHE = 'vault-offline-v1';
self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(['/offline.html', '/app.css'])));
});
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.mode === 'navigate') {
    event.respondWith(fetch(event.request).catch(() => caches.match('/offline.html')));
  } else if (url.pathname === '/app.css') {
    event.respondWith(fetch(event.request).catch(() => caches.match('/app.css')));
  }
});
