// gopush service worker: shows Web Push notifications. The push carries the notification's
// ciphertext; it is decrypted here with the topic key the page stored in IndexedDB, so the
// server and the push service never see the text.
const DB_NAME = 'gopush', STORE = 'topic-keys'

function openDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1)
    req.onupgradeneeded = () => req.result.createObjectStore(STORE)
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

async function topicKey(topic) {
  const db = await openDB()
  try {
    return await new Promise((resolve, reject) => {
      const req = db.transaction(STORE, 'readonly').objectStore(STORE).get(topic)
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => reject(req.error)
    })
  } finally { db.close() }
}

function unb64(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/')
  while (s.length % 4) s += '='
  return Uint8Array.from(atob(s), c => c.charCodeAt(0))
}

async function decrypt(keyText, ciphertext) {
  const bytes = unb64(ciphertext)
  const key = await crypto.subtle.importKey('raw', unb64(keyText), { name: 'AES-GCM' }, false, ['decrypt'])
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.slice(12))
  return new TextDecoder().decode(plain)
}

// {"title": "...", "body": "..."} messages get a title; anything else is the body
function parseMessage(text) {
  try {
    const m = JSON.parse(text)
    if (m && typeof m === 'object' && typeof m.body === 'string') return { title: typeof m.title === 'string' ? m.title : '', body: m.body }
  } catch {}
  return { title: '', body: text }
}

async function showPush(event) {
  let topic = '', seq = 0, title = 'gopush', body = 'New notification: open gopush to read it'
  try {
    const p = event.data ? event.data.json() : {}
    topic = typeof p.topic === 'string' ? p.topic : ''
    seq = Number.isSafeInteger(p.seq) ? p.seq : 0
    if (topic) title = `gopush · ${topic}`
    if (typeof p.ciphertext === 'string' && topic) {
      const key = await topicKey(topic)
      if (key) {
        const m = parseMessage(await decrypt(key, p.ciphertext))
        if (m.title) title = m.title
        body = m.body
      }
    }
  } catch {}
  await self.registration.showNotification(title.slice(0, 200), {
    body: body.slice(0, 2000),
    tag: `${topic}:${seq}`,
    icon: '/icons/icon-192.png',
    badge: '/icons/badge-96.png',
    timestamp: Date.now(),
    data: { url: topic ? `/?topic=${encodeURIComponent(topic)}` : '/' },
  })
}

self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()))
self.addEventListener('push', event => event.waitUntil(showPush(event)))
self.addEventListener('notificationclick', event => {
  event.notification.close()
  const url = new URL(event.notification.data?.url || '/', self.location.origin)
  if (url.origin !== self.location.origin) return
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true })
    for (const w of windows) {
      if ('focus' in w) { await w.focus(); if ('navigate' in w) await w.navigate(url.href); return }
    }
    await self.clients.openWindow(url.href)
  })())
})
