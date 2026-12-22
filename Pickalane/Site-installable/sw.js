const prefix="priorite-"+self.registration.scope+"-";
const version=prefix+'6143539d526d9b';
const files=['index.html','manifest.webmanifest','icon-192.png','icon-512.png'].map(f=>new URL(f,self.registration.scope).href);
self.addEventListener('install',e=>e.waitUntil(caches.open(version).then(c=>c.addAll(files))));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith(prefix)&&k!==version).map(k=>caches.delete(k))))));
self.addEventListener('fetch',e=>{
 if(e.request.method!=='GET')return;
 const u=new URL(e.request.url);u.search='';u.hash='';
 const url=u.href===self.registration.scope?files[0]:u.href;
 if(!files.includes(url))return;
 e.respondWith(fetch(e.request).catch(()=>caches.open(version).then(c=>c.match(url))))
});
