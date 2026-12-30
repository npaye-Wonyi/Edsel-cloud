// Self-retiring worker: clears the old cache so visitors always get the newest version.
self.addEventListener('install', function(){ self.skipWaiting(); });
self.addEventListener('activate', function(e){
  e.waitUntil((async function(){
    try{ var keys = await caches.keys(); await Promise.all(keys.map(function(k){ return caches.delete(k); })); }catch(x){}
    try{ await self.registration.unregister(); }catch(x){}
    try{ var cs = await self.clients.matchAll(); cs.forEach(function(c){ c.navigate(c.url); }); }catch(x){}
  })());
});
