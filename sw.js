/* เว็บนี้ย้ายไปอยู่ในแอป Guide Focus Tigger แล้ว: ล้างของที่เก็บไว้ในเครื่องแล้วเลิกทำงาน */
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) await caches.delete(k);
    await self.registration.unregister();
    for (const c of await self.clients.matchAll({ type: "window" })) c.navigate("/wepsupply/bar/");
  })());
});
