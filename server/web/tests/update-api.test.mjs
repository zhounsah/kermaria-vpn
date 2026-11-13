import test from "node:test";
import assert from "node:assert/strict";
import { UpdateRequests, UpdateRequestError, isMsiVersion, readAutomaticPolicy, isUpdateObservation } from "../src/updateApi.ts";
import { isDeploymentMode } from "../src/deploymentMode.ts";

test("vue globale : observations disponibles et scope candidat explicites", () => {
  assert.equal(isDeploymentMode("PREPRODUCTION_CANDIDATE"), true);
  assert.equal(isDeploymentMode("PROD_STANDBY"), false);
  assert.equal(isUpdateObservation({status:"unavailable"}), true);
  assert.equal(isUpdateObservation({status:"available",count:0,lastReceivedAt:null,source:"machine_reports"}), true);
  assert.equal(isUpdateObservation({status:"available",count:2,lastReceivedAt:"2026-11-08T18:00:00Z",source:"machine_reports"}), true);
  assert.equal(isUpdateObservation({status:"available",count:-1,lastReceivedAt:null,source:"machine_reports"}), false);
  assert.equal(isUpdateObservation({status:"available",count:2,lastReceivedAt:null,source:"machine_reports"}), false);
  assert.equal(isUpdateObservation({status:"available",count:1,lastReceivedAt:"invalide",source:"machine_reports"}), false);
});

const json = (value, status=200) => new Response(JSON.stringify(value), {status,headers:{"Content-Type":"application/json"}});
test("clôture de groupe : CSRF, reprise et refus serveur", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); const calls=[];
  const id="797e8910-d832-42ad-908d-bfbf5d8ba405";
  globalThis.fetch=async (url,options) => { calls.push({url,options}); return json({rolloutId:id,status:"closed"},201); };
  const api=new UpdateRequests("csrf-token","org-lab");
  await api.closeGroupRollout(id,"motif test"); await api.closeGroupRollout(id,"motif test");
  assert.equal(calls[0].url,`/api/v1/updates/group-rollouts/${id}/close`);
  assert.equal(calls[0].options.headers["X-KVPN-CSRF"],"csrf-token");
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[1].options.headers["Idempotency-Key"]);
  globalThis.fetch=async ()=>json({},409);
  await assert.rejects(api.closeGroupRollout(id,"autre motif"),/refused/);
});
test("groupes : portée, CSRF et reprise idempotente", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); const calls=[];
  globalThis.fetch=async (url,options) => { calls.push({url,options}); return url.endsWith("group-policy")
    ? json({mode:"LAB_ONLY",organization:"org-lab",status:"stored"},201)
    : json({catalogRevision:5,groupId:"pilot",groupRevision:2,status:"planned"},201); };
  const api=new UpdateRequests("csrf-token","org-lab");
  const file=new File([JSON.stringify({payload:"fixture",signature:"fixture"})],"groups.json");
  await api.publishGroups(file,"motif test"); await api.publishGroups(file,"motif test");
  await api.scheduleGroup(5,"0.1.2","pilot",2,"2026-11-08T12:00:00Z",1,30,"motif test");
  await api.scheduleGroup(5,"0.1.2","pilot",2,"2026-11-08T12:00:00Z",1,30,"motif test");
  assert.equal(calls[0].options.headers["X-KVPN-CSRF"],"csrf-token");
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[1].options.headers["Idempotency-Key"]);
  assert.equal(calls[2].options.headers["Idempotency-Key"],calls[3].options.headers["Idempotency-Key"]);
  assert.deepEqual(JSON.parse(calls[2].options.body),{catalogRevision:5,version:"0.1.2",groupId:"pilot",groupRevision:2,notBefore:"2026-11-08T12:00:00Z",batchSize:1,intervalMinutes:30});
  globalThis.fetch=async ()=>json({mode:"LAB_ONLY",organization:"org-other",status:"stored"},201);
  await assert.rejects(api.publishGroups(file,"autre motif"),/unexpected/);
});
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

test("publication explicite : idempotence sans preuve de remise", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); const calls=[];
  globalThis.fetch=async (url,options) => {calls.push({url,options});return json({version:"0.1.2",catalogRevision:5,status:"publication_recorded",packageStatus:"quarantined",delivery:"not_asserted"},201);};
  const api=new UpdateRequests("csrf-token","org-lab");
  await api.publishDecision(5,"0.1.2","motif test");await api.publishDecision(5,"0.1.2","motif test");
  assert.equal(calls[0].url,"/api/v1/updates/packages/0.1.2/publish");
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[1].options.headers["Idempotency-Key"]);
  globalThis.fetch=async ()=>json({version:"0.1.2",catalogRevision:5,status:"publication_recorded",packageStatus:"quarantined",delivery:"available"},200);
  await assert.rejects(api.publishDecision(5,"0.1.2","motif test"),/unexpected/);
});

test("politique automatique : état absent, indisponible et validation stricte", () => {
  assert.deepEqual(readAutomaticPolicy(undefined), {kind:"unavailable"});
  assert.deepEqual(readAutomaticPolicy(null), {kind:"absent"});
  const disabled = {enabled:false,catalogRevision:0,version:"",clients:[],expiresAt:"0001-01-01T00:00:00+00:00"};
  assert.equal(readAutomaticPolicy(disabled).kind,"recorded");
  const enabled = {enabled:true,catalogRevision:5,version:"0.1.2",clients:["client-a"],expiresAt:"2099-01-01T00:00:00Z"};
  assert.equal(readAutomaticPolicy(enabled).kind,"recorded");
  for (const value of [{...enabled,clients:[]},{...enabled,clients:["a","a"]},{...enabled,clients:["client.a"]},
    {...enabled,version:"0.1.2.0"},{...enabled,catalogRevision:0},{...enabled,expiresAt:"invalide"},
    {...disabled,clients:["client-a"]},true]) assert.equal(readAutomaticPolicy(value).kind,"unavailable");
});

test("politique automatique : refus, reprise idempotente et nouvelle décision", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old); const calls=[];
  let attempt=0;
  globalThis.fetch=async (url,options) => {
    calls.push({url,options}); attempt++;
    if (attempt===1) throw new TypeError("coupure");
    if (attempt===2) return json({},503);
    return json({mode:"LAB_ONLY",status:"stored",enabled:JSON.parse(options.body).enabled},201);
  };
  const api=new UpdateRequests("csrf-token","org-lab");
  const policy={enabled:true,catalogRevision:5,version:"0.1.2",clients:["client-a"],expiresAt:new Date(Date.now()+3600000).toISOString()};
  await assert.rejects(api.automaticPolicy(policy,"motif test"));
  await assert.rejects(api.automaticPolicy(policy,"motif test"), error => error instanceof UpdateRequestError && error.status===503);
  await api.automaticPolicy(policy,"motif test");
  assert.equal(calls[0].url,"/api/v1/updates/automatic-policy");
  assert.equal(calls[0].options.headers["X-KVPN-CSRF"],"csrf-token");
  assert.equal(calls[0].options.headers["X-Action-Reason"],"motif test");
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[1].options.headers["Idempotency-Key"]);
  assert.equal(calls[1].options.headers["Idempotency-Key"],calls[2].options.headers["Idempotency-Key"]);
  assert.deepEqual(JSON.parse(calls[2].options.body),policy);
  const disabled={enabled:false,catalogRevision:0,version:"",clients:[],expiresAt:"0001-01-01T00:00:00Z"};
  await api.automaticPolicy(disabled,"motif test");
  await api.automaticPolicy(policy,"motif test");
  assert.notEqual(calls[2].options.headers["Idempotency-Key"],calls[4].options.headers["Idempotency-Key"]);
  for (const invalid of [{...policy,clients:[]},{...policy,version:"0.1.02"},{...policy,expiresAt:new Date(Date.now()-1000).toISOString()}, {...policy,expiresAt:new Date(Date.now()+31*86400000).toISOString()}])
    await assert.rejects(api.automaticPolicy(invalid,"motif test"),/invalid/);
  await assert.rejects(api.automaticPolicy(policy,"  "),/invalid/);
  assert.equal(calls.length,5);
  globalThis.fetch=async ()=>json({mode:"LAB_ONLY",status:"stored",enabled:false},200);
  await assert.rejects(api.automaticPolicy(policy,"motif test"),/unexpected/);
});
