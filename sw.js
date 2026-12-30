var C='edsel-v1';
var SHELL=['./','./index.html','./manifest.webmanifest','./icon-192.png','./icon-512.png'];
self.addEventListener('install',function(e){ self.skipWaiting(); e.waitUntil(caches.open(C).then(function(c){return c.addAll(SHELL);}).catch(function(){})); });
self.addEventListener('activate',function(e){ e.waitUntil(self.clients.claim()); });
self.addEventListener('fetch',function(e){
  if(e.request.method!=='GET') return;
  e.respondWith(
    caches.match(e.request).then(function(r){
      return r || fetch(e.request).then(function(resp){
        try{ if(new URL(e.request.url).origin===location.origin){ var cl=resp.clone(); caches.open(C).then(function(c){c.put(e.request,cl);}); } }catch(x){}
        return resp;
      }).catch(function(){ return caches.match('./index.html'); });
    })
  );
});
