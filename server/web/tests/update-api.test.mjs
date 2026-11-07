import test from "node:test";
import assert from "node:assert/strict";
import { UpdateRequests, isMsiVersion } from "../src/updateApi.ts";

const json = (value, status=200) => new Response(JSON.stringify(value), {status,headers:{"Content-Type":"application/json"}});
test("publication : CSRF, quarantaine et reprise idempotente", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); const calls=[]; let packageAttempts=0;
  globalThis.fetch=async (url, options) => {
    calls.push({url,options});
    if(url.endsWith("/catalogs")) return json({organization:"org-lab",revision:5,status:"stored"},201);
    if(url.includes("/packages/")) { packageAttempts++; return packageAttempts===1 ? json({},503) : json({version:"0.1.2",catalogRevision:5,status:"quarantined"},201); }
    throw new Error("unexpected");
  };
  const api=new UpdateRequests("csrf-token","org-lab");
  const catalog=new File([JSON.stringify({payload:btoa(JSON.stringify({revision:5})),signature:"fixture"})],"catalog.json",{type:"application/json",lastModified:1});
  const msi=new File(["fixture"],"fixture.msi",{lastModified:1});
  await assert.rejects(api.publish(catalog,msi,"0.1.2","motif test"));
  await api.publish(catalog,msi,"0.1.2","motif test");
  assert.equal(calls.length,4);assert.equal(calls[0].options.headers["X-KVPN-CSRF"],"csrf-token");
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[2].options.headers["Idempotency-Key"]);
  assert.equal(calls[1].options.headers["Idempotency-Key"],calls[3].options.headers["Idempotency-Key"]);
  assert.equal(calls[1].options.headers["Content-Type"],"application/octet-stream");
});
test("plan : ciblage explicite et refus d'une réponse qui prétend vérifier les cibles", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); let body;
  globalThis.fetch=async (_url,options) => {body=JSON.parse(options.body);return json({catalogRevision:5,status:"planned",targetVerification:"verified"},201);};
  const api=new UpdateRequests("csrf-token","org-lab");
  await assert.rejects(api.schedule(5,"0.1.2",["client-a"],"2026-11-08T12:00:00Z",1,30,"motif test"),/unexpected/);
  assert.deepEqual(body.clients,["client-a"]);assert.equal(body.catalogRevision,5);
});

test("version MSI canonique", () => { assert.ok(isMsiVersion("0.1.2")); assert.ok(isMsiVersion("0.1.3")); for (const v of ["0.1.0-rc.2", "0.1.2.0", "0.01.2", "256.1.2", "0.1.65536"]) assert.equal(isMsiVersion(v), false); });

test("politique signée : CSRF, rôle serveur et rejeu identique", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); const calls=[];
  globalThis.fetch=async (url,options) => {calls.push({url,options});return json({mode:"LAB_ONLY",organization:"org-lab",status:"stored"},201);};
  const api=new UpdateRequests("csrf-token","org-lab");
  const file=new File([JSON.stringify({payload:"fixture",signature:"fixture"})],"policy.json");
  await api.publishPolicy(file,"motif test"); await api.publishPolicy(file,"motif test");
  assert.equal(calls[0].url,"/api/v1/updates/machine-policy");
  assert.equal(calls[0].options.headers["X-KVPN-CSRF"],"csrf-token");
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[1].options.headers["Idempotency-Key"]);
  globalThis.fetch=async ()=>json({},403); await assert.rejects(api.publishPolicy(file,"autre motif"),/refused/);
});

test("approbation Authenticode : réponse historique, quarantaine et idempotence", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); const calls=[];
  globalThis.fetch=async (url,options) => {calls.push({url,options});return json({version:"0.1.2",catalogRevision:5,status:"approval_recorded_historical",packageStatus:"quarantined"},201);};
  const api=new UpdateRequests("csrf-token","org-lab");
  await api.approve(5,"0.1.2","motif test");await api.approve(5,"0.1.2","motif test");
  assert.equal(calls[0].options.headers["X-KVPN-CSRF"],"csrf-token");
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[1].options.headers["Idempotency-Key"]);
  globalThis.fetch=async ()=>json({version:"0.1.2",catalogRevision:5,status:"approved",packageStatus:"published"},200);
  await assert.rejects(api.approve(5,"0.1.2","motif test"),/unexpected/);
});

test("publication explicite : idempotence et distribution indisponible", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); const calls=[];
  globalThis.fetch=async (url,options) => {calls.push({url,options});return json({version:"0.1.2",catalogRevision:5,status:"publication_recorded",packageStatus:"quarantined",delivery:"unavailable"},201);};
  const api=new UpdateRequests("csrf-token","org-lab");
  await api.publishDecision(5,"0.1.2","motif test");await api.publishDecision(5,"0.1.2","motif test");
  assert.equal(calls[0].url,"/api/v1/updates/packages/0.1.2/publish");
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[1].options.headers["Idempotency-Key"]);
  globalThis.fetch=async ()=>json({version:"0.1.2",catalogRevision:5,status:"publication_recorded",packageStatus:"quarantined",delivery:"available"},200);
  await assert.rejects(api.publishDecision(5,"0.1.2","motif test"),/unexpected/);
});
