import "./port-change.test.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { loginAdmin, restoreAdminSession, logoutAdmin, enrollClient, parseEnrollmentAcl, listEnrollments, listEffectiveSessions, readEffectiveL3, validatePublicCa, publicManifest, createEngineHub, deleteEngineHub, createHub, loadDashboard, sessionTargets, disconnectSession, canUse, requestProviderPlan, requestProviderConnect } from "../src/api.ts";
import { ProviderConnectAttempt, providerConnectInput, ProviderPlanAttempt } from "../src/api.ts";
import { deploymentLabel, deploymentSubtitle, loadDeploymentInfo } from "../src/deploymentMode.ts";
import { verifyProfileDownload } from "../src/profileDownload.ts";

test("profil téléchargé : mêmes cibles et empreintes que celles approuvées", async () => {
  const primaryPin = "A".repeat(64);
  const fallbackPin = "B".repeat(64);
  const expected = {
    profileId: "fixture", profileSha256: "c".repeat(64), authentication: "CommercialCertificate",
    rootEmbedded: false, rootDerBase64: "",
    endpoints: [
      { address: "192.0.2.10", port: 443, serverCertificateSha256: primaryPin },
      { address: "192.0.2.10", port: 9443, serverCertificateSha256: fallbackPin },
    ],
  };
  const profile = {
    Id: expected.profileId, Authentication: expected.authentication,
    TransportRemoteIp: "192.0.2.10", TransportRemotePort: 443,
    TlsServerCertificateSha256: primaryPin,
    TlsEndpoints: [
      { Address: "192.0.2.10", Port: 443 },
      { Address: "192.0.2.10", Port: 9443, ServerCertificateSha256: fallbackPin },
    ],
  };
  function download(profile) {
    const bytes = Buffer.from(JSON.stringify({ Mode: "ACTIVE_CANDIDATE", Profiles: [profile] }));
    return {
      profileSha256: expected.profileSha256, clientInstalled: false, policySigned: false, rootImportedToSystem: false,
      profileDocumentBase64: bytes.toString("base64"), documentSha256: createHash("sha256").update(bytes).digest("hex"),
      downloadFileName: "profile.json",
    };
  }
  assert.equal((await verifyProfileDownload(download(profile), expected)).filename, "profile.json");
  for (const fallback of [
    { ...profile.TlsEndpoints[1], ServerCertificateSha256: primaryPin },
    { ...profile.TlsEndpoints[1], Address: "192.0.2.11" },
    { ...profile.TlsEndpoints[1], Port: 8443 },
  ]) {
    await assert.rejects(verifyProfileDownload(download({ ...profile, TlsEndpoints: [profile.TlsEndpoints[0], fallback] }), expected),
      /profile_endpoint_review_mismatch/);
  }
});

test("mode avant connexion : branding neutre, laboratoire et indisponibilité distincts", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  assert.equal(deploymentLabel("PREPRODUCTION_CANDIDATE", "fr"), "Kermaria VPN");
  assert.equal(deploymentLabel("PREPRODUCTION_CANDIDATE", "en"), "Kermaria VPN");
  assert.equal(deploymentLabel("LAB_ONLY", "fr"), "Laboratoire");
  assert.equal(deploymentLabel("LAB_ONLY", "en"), "Laboratory");
  assert.equal(deploymentLabel(undefined, "fr"), "Mode indisponible");
  assert.equal(deploymentLabel(undefined, "en"), "Mode unavailable");
  assert.equal(deploymentSubtitle("PREPRODUCTION_CANDIDATE", "fr"), "Administration de Kermaria VPN.");
  assert.equal(deploymentSubtitle("PREPRODUCTION_CANDIDATE", "en"), "Kermaria VPN administration.");
  assert.equal(deploymentSubtitle("LAB_ONLY", "fr"), "Supervision et configuration de Kermaria VPN en laboratoire.");
  assert.equal(deploymentSubtitle("LAB_ONLY", "en"), "Monitor and configure Kermaria VPN in a laboratory.");
  assert.equal(deploymentSubtitle(undefined, "fr"), "Administration de Kermaria VPN.");
  globalThis.fetch = async (url, options) => { assert.equal(url, "/deployment.json"); assert.equal(options.cache, "no-store"); return json({schema:1, mode:"PREPRODUCTION_CANDIDATE",windowsAuthentication:true}); };
  assert.equal((await loadDeploymentInfo()).windowsAuthentication, true);
  for (const value of [{schema:1,mode:"PRODUCTION",windowsAuthentication:true}, {schema:1,mode:"LAB_ONLY"}, {schema:2,mode:"LAB_ONLY",windowsAuthentication:false}]) {
    globalThis.fetch = async () => json(value);
    await assert.rejects(loadDeploymentInfo(), /unexpected/);
  }
});

test("liste isolée, observation du port et moteur indisponible", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const value = {mode:"LAB_ONLY", organization:"org-lab", engineState:"unavailable", enrollments:[{clientId:"client-a",hubId:"hub-a",portId:1,lastConfirmedState:"applied",revision:3,updatedAt:"2026-11-04T19:00:00Z",portSession:"unavailable",clientSession:"unavailable"}]};
  globalThis.fetch = async (url, options) => { assert.equal(url,"/api/v1/enrollments"); assert.equal(options.cache,"no-store"); return json(value); };
  assert.equal((await listEnrollments("token","org-lab")).enrollments[0].portSession,"unavailable");
  value.enrollments[0].portSession = "connected";
  await assert.rejects(listEnrollments("token","org-lab"), /unexpected/);
  value.engineState = "available";
  assert.equal((await listEnrollments("token","org-lab")).enrollments[0].portSession,"connected");
  value.enrollments[0].clientSession = "connected";
  assert.equal((await listEnrollments("token","org-lab")).enrollments[0].clientSession,"connected");
  value.enrollments[0].portSession = "not_observed";
  await assert.rejects(listEnrollments("token","org-lab"), /unexpected/);
  await assert.rejects(listEnrollments("token","org-other"), /unexpected/);
});

const capabilities = {mode:"LAB_ONLY", organization:"org-lab", role:"auditor", permissions:["observe"], engineReadConfigured:true, engineControlConfigured:false};
const inventory = {version:1,mode:"LAB_ONLY",organization:"org-lab",source:"engine",fallback:false,quicObservedSessions:1,providers:[{id:"quic",state:"unavailable",l2:true,l3:true}, ...["ikev2","openvpn","sstp","wireguard"].map(id => ({id,state:"unsupported",l2:false,l3:false}))]};
const json = value => new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } });

test("contrôle connexion : inventaire et droits obligatoires, aucun fournisseur non pris en charge", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  let calls = 0; globalThis.fetch = async () => { calls++; throw new Error("unexpected fetch"); };
  const context = {csrf:"csrf",organization:"org-lab",capabilities:{...capabilities,role:"admin",permissions:["engine.provider.connect"]},inventory:structuredClone(inventory)};
  const fields = {providerId:"gw-a",protocol:"quic",layer:"L3",routes:[],dnsSuffixes:[],reason:"essai"};
  const attempt = new ProviderConnectAttempt();
  for (const changed of [
    {...context,csrf:""}, {...context,inventory:null}, {...context,organization:"org-other"},
    {...context,capabilities:{...context.capabilities,role:"auditor"}},
    {...context,capabilities:{...context.capabilities,permissions:[]}},
    {...context,inventory:{...inventory,fallback:true}},
    {...context,inventory:{...inventory,providers:[...inventory.providers.slice(0,4),inventory.providers[0]]}},
    {...context,inventory:{...inventory,providers:inventory.providers.map(p => p.id === "openvpn" ? {...p,state:"unavailable",l3:true} : p)}}
  ]) await assert.rejects(attempt.submit(changed,fields), /forbidden/);
  for (const protocol of ["ikev2","openvpn","sstp","wireguard","unknown",""]) {
    for (const layer of ["L2","L3"]) await assert.rejects(attempt.submit(context,{...fields,protocol,layer}), /invalid_provider/);
  }
  for (const changed of [{...fields,providerId:""},{...fields,reason:"  "},{...fields,reason:"test\ninterdit"},{...fields,layer:"L4"}]) await assert.rejects(attempt.submit(context,changed));
  assert.equal(calls,0);
  assert.equal(providerConnectInput(context,{...fields,layer:"L2"}).input.layer,"L2");
});

test("contrôle connexion : 503 honnête, idempotence et interaction concurrente", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const context = {csrf:"csrf",organization:"org-lab",capabilities:{...capabilities,role:"admin",permissions:["engine.provider.connect"]},inventory:structuredClone(inventory)};
  const fields = {providerId:"gw-a",protocol:"quic",layer:"L3",routes:["10.1.0.0/16"],dnsSuffixes:[],reason:"essai"};
  const calls = []; let release;
  globalThis.fetch = async (url, options) => {
    calls.push({url,options});
    if (calls.length === 1) await new Promise(resolve => { release = resolve; });
    return new Response(JSON.stringify({mode:"LAB_ONLY",organization:"org-lab",result:"unavailable",reason:"provider_activation_unavailable",fallback:false}),{status:503});
  };
  const attempt = new ProviderConnectAttempt();
  const first = attempt.submit(context,fields);
  await assert.rejects(attempt.submit(context,fields),/busy/);
  release(); assert.equal(await first,"unavailable");
  assert.equal(await attempt.submit(context,fields),"unavailable");
  assert.equal(calls[0].url,"/api/v1/engine/providers/connect");
  assert.equal(calls[0].options.headers["X-Action-Reason"],"essai");
  assert.deepEqual(JSON.parse(calls[0].options.body),{providerId:"gw-a",protocol:"quic",layer:"L3",routes:["10.1.0.0/16"],dnsSuffixes:[]});
  assert.equal(calls[0].options.headers["Idempotency-Key"],calls[1].options.headers["Idempotency-Key"]);
  await attempt.submit(context,{...fields,reason:"autre motif"});
  assert.notEqual(calls[1].options.headers["Idempotency-Key"],calls[2].options.headers["Idempotency-Key"]);
  await attempt.submit({...context,csrf:"new-csrf"},{...fields,reason:"autre motif"});
  assert.notEqual(calls[2].options.headers["Idempotency-Key"],calls[3].options.headers["Idempotency-Key"]);
});

test("planification : refus réel lié à l'organisation, sans faux candidat", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const input = {providerId:"gw",protocol:"quic",layer:"L3",routes:["10.1.0.0/16"],dnsSuffixes:[]};
  const key = "11111111-1111-4111-8111-111111111111";
  let value = {mode:"LAB_ONLY",organization:"org-lab",result:"unavailable",reason:"planner_or_verified_inputs_unavailable",fallback:false};
  let status = 503;
  globalThis.fetch = async (url, options) => {
    assert.equal(url,"/api/v1/engine/providers/plan");
    assert.equal(options.headers["X-KVPN-CSRF"],"csrf");
    assert.equal(options.headers["Idempotency-Key"],key);
    assert.deepEqual(JSON.parse(options.body),input);
    return new Response(JSON.stringify(value), {status,headers:{"Content-Type":"application/json"}});
  };
  assert.equal(await requestProviderPlan("csrf","org-lab",input,"motif",key),"unavailable");
  value = {...value,organization:"org-other"};
  await assert.rejects(requestProviderPlan("csrf","org-lab",input,"motif",key),/unexpected/);
  value = {...value,organization:"org-lab",fallback:true};
  await assert.rejects(requestProviderPlan("csrf","org-lab",input,"motif",key),/unexpected/);
  status = 200; value = {...value,result:"ready"};
  await assert.rejects(requestProviderPlan("csrf","org-lab",input,"motif",key),/unexpected/);
});

test("connexion : aucun état connecté ni repli accepté", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const input = {providerId:"wg",protocol:"wireguard",layer:"L3",routes:[],dnsSuffixes:[]};
  let value = {mode:"LAB_ONLY",organization:"org-lab",result:"unavailable",reason:"provider_activation_unavailable",fallback:false};
  let status = 503;
  globalThis.fetch = async (url, options) => {
    assert.equal(url,"/api/v1/engine/providers/connect");
    assert.equal(options.headers["X-KVPN-CSRF"],"csrf");
    assert.deepEqual(JSON.parse(options.body),input);
    return new Response(JSON.stringify(value), {status,headers:{"Content-Type":"application/json"}});
  };
  assert.equal(await requestProviderConnect("csrf","org-lab",input,"motif",crypto.randomUUID()),"unavailable");
  value = {...value,organization:"org-other"};
  await assert.rejects(requestProviderConnect("csrf","org-lab",input,"motif",crypto.randomUUID()),/unexpected/);
  value = {...value,organization:"org-lab",fallback:true};
  await assert.rejects(requestProviderConnect("csrf","org-lab",input,"motif",crypto.randomUUID()),/unexpected/);
  status = 200; value = {...value,result:"connected",fallback:false};
  await assert.rejects(requestProviderConnect("csrf","org-lab",input,"motif",crypto.randomUUID()),/unexpected/);
});

test("inventaire moteur lié à l'organisation, sans repli ni état connecté", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  let current = structuredClone(inventory);
  const snapshot = {version:2,mode:"LAB_ONLY",organization:"org-lab",engineState:"available",hubs:[],sessions:[]};
  globalThis.fetch = async url => url.endsWith("/health") ? json({mode:"LAB_ONLY",engineState:"available"}) : url.endsWith("/hubs") ? json({organization:"org-lab",hubs:[]}) : url.endsWith("/audit") ? json({entries:[]}) : url.endsWith("/capabilities") ? json(capabilities) : url.endsWith("/providers") ? (current === null ? new Response(null,{status:503}) : json(current)) : json(snapshot);
  assert.deepEqual((await loadDashboard("token")).providers, current);
  for (const mutate of [
    x => x.organization = "org-other", x => x.fallback = true,
    x => x.providers[0].state = "connected", x => x.providers[1].l2 = true,
    x => x.providers[1].id = "quic", x => x.quicObservedSessions = -1
  ]) { current = structuredClone(inventory); mutate(current); await assert.rejects(loadDashboard("token"), /unexpected/); }
  current = null;
  assert.equal((await loadDashboard("token")).providers, null);
});

test("ACL vide explicitement réservée à la proposition du premier port", async t => {
  assert.deepEqual(parseEnrollmentAcl("", true), []);
  assert.throws(() => parseEnrollmentAcl("", false), /invalid_acl/);
  assert.throws(() => parseEnrollmentAcl("1:2", true), /invalid_acl/);
  assert.throws(() => parseEnrollmentAcl("1:", false), /invalid_acl/);
  assert.deepEqual(parseEnrollmentAcl("1:2, 2:1", false), [{fromPort:1,toPort:2},{fromPort:2,toPort:1}]);
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const input = {hubId:"hub-a",portId:1,vlanId:1,clientId:"client-a",mac:"02:00:00:00:00:01",certificateThumbprint:"a".repeat(64),certificateDerBase64:"fixture",acl:[]};
  globalThis.fetch = async () => json({mode:"LAB_ONLY",organization:"org-lab",clientId:"client-a",state:"applied",revision:1});
  await assert.rejects(enrollClient("csrf","org-lab",input,"raison","key"), /unexpected/);
  assert.equal((await enrollClient("csrf","org-lab",input,"raison","key",true)).state,"applied");
});

test("session admin : le secret est limité à l'ouverture et les mutations portent le CSRF", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const calls = []; const csrf = "a".repeat(43);
  globalThis.fetch = async (url, options) => {
    calls.push({url, options});
    return url.endsWith("logout") ? new Response(null, {status:204}) : json({mode:"LAB_ONLY",csrf,expiresAt:"2026-11-04T20:00:00Z"});
  };
  assert.equal(await loginAdmin("secret-temporaire"), csrf);
  assert.equal(calls[0].options.headers.Authorization, "Bearer secret-temporaire");
  assert.equal(await restoreAdminSession(), csrf);
  assert.equal(calls[1].options.headers, undefined);
  await logoutAdmin(csrf);
  assert.equal(calls[2].options.headers["X-KVPN-CSRF"], csrf);
  assert.equal(calls[2].options.headers.Authorization, undefined);
  globalThis.fetch = async () => json({mode:"LAB_ONLY",csrf:"invalide",expiresAt:"2026-11-04T20:00:00Z"});
  await assert.rejects(restoreAdminSession(), /unexpected/);
});

test("lit uniquement un état moteur indisponible et des hubs simulés", async t => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async url => {
    if (url.endsWith("/capabilities")) return json(capabilities);
    if (url.endsWith("/health")) return json({ mode: "LAB_ONLY", engineState: "unavailable" });
    if (url.endsWith("/hubs")) return json({ organization: "org-lab", hubs: [] });
    return json({ entries: [] });
  };
  assert.deepEqual(await loadDashboard("test-token"), { organization: "org-lab", hubs: [], audit: [], engine: null, providers: null, capabilities });
  globalThis.fetch = async () => json({ mode: "LAB_ONLY", engineState: "connected" });
  await assert.rejects(loadDashboard("test-token"), /unexpected/);
});

test("signale un jeton refusé", async t => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async () => new Response("", { status: 401 });
  await assert.rejects(loadDashboard("invalid-token"), /unauthorized/);
});

test("transmet motif et idempotence sans organisation choisie par le client", async t => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  let request;
  globalThis.fetch = async (url, options) => { request = { url, ...options }; return new Response("", { status: 201 }); };
  await createHub("test-token", "hub-a", "Hub A", "test lab");
  assert.equal(request.url, "/api/v1/hubs");
  assert.deepEqual(JSON.parse(request.body), { id: "hub-a", name: "Hub A" });
  assert.equal(request.headers["X-KVPN-CSRF"], "test-token");
  assert.equal(request.headers.Authorization, undefined);
  assert.match(request.headers["Idempotency-Key"], /^[0-9a-f-]{36}$/);
  assert.equal(request.headers["X-Action-Reason"], "test lab");
});

 test("affiche seulement les observations du moteur de la même organisation", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const snapshot = {version:2, mode:"LAB_ONLY", organization:"org-lab", engineState:"available", hubs:[{id:"lab",ports:[],counters:{received:"18446744073709551615",receivedBytes:"120",forwarded:"1",forwardedBytes:"60",dropped:"0",rateLimited:"0",macFlaps:"0"}}], sessions:[]};
  globalThis.fetch = async url => url.endsWith("/health") ? json({mode:"LAB_ONLY",engineState:"available"}) : url.endsWith("/hubs") ? json({organization:"org-lab",hubs:[]}) : url.endsWith("/audit") ? json({entries:[]}) : url.endsWith("/capabilities") ? json(capabilities) : url.endsWith("/providers") ? json(inventory) : json(snapshot);
  assert.deepEqual((await loadDashboard("token")).engine, snapshot);
  snapshot.hubs[0].counters.received = "18446744073709551616";
  await assert.rejects(loadDashboard("token"), /unexpected/);
  snapshot.hubs[0].counters.received = "1";
  snapshot.organization = "autre";
  await assert.rejects(loadDashboard("token"), /unexpected/);
});

test("instantané : métadonnées optionnelles des clients et de la passerelle conservées", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const counters = {received:"0",receivedBytes:"0",forwarded:"0",forwardedBytes:"0",dropped:"0",rateLimited:"0",macFlaps:"0"};
  const snapshot = {version:2, mode:"LAB_ONLY", organization:"org-lab", engineState:"available", connectedClients:1, hubs:[{id:"lab",ports:[{id:1,state:"connected"},{id:2,state:"connected"}],counters}], sessions:[{hubId:"lab",portId:1,state:"connected",clientId:"poste-a",role:"client"},{hubId:"lab",portId:2,state:"connected",clientId:null,role:"gateway"}]};
  globalThis.fetch = async url => url.endsWith("/health") ? json({mode:"LAB_ONLY",engineState:"available"}) : url.endsWith("/hubs") ? json({organization:"org-lab",hubs:[]}) : url.endsWith("/audit") ? json({entries:[]}) : url.endsWith("/capabilities") ? json(capabilities) : url.endsWith("/providers") ? json(inventory) : json(snapshot);
  assert.deepEqual((await loadDashboard("token")).engine, snapshot);
  snapshot.connectedClients = null;
  delete snapshot.sessions[0].clientId; delete snapshot.sessions[0].role;
  assert.deepEqual((await loadDashboard("token")).engine, snapshot);
});

test("transmet une clé de reprise stable pour le hub moteur", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const calls = [];
  globalThis.fetch = async (url, options) => { calls.push({url, ...options}); return json({mode:"LAB_ONLY", id:"engine-a", result:"created"}); };
  const key = "391a568f-bec0-4924-badd-94c5fa0b8caa";
  await createEngineHub("token", "engine-a", "Test", "raison", key);
  await createEngineHub("token", "engine-a", "Test", "raison", key);
  assert.equal(calls[0].url, "/api/v1/engine/hubs");
  assert.equal(calls[0].headers["Idempotency-Key"], key);
  assert.equal(calls[1].headers["Idempotency-Key"], key);
  assert.deepEqual(JSON.parse(calls[0].body), {id:"engine-a",name:"Test"});
});

test("suppression : clé stable et confirmation du moteur obligatoires", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  let request;
  globalThis.fetch = async (url, options) => { request = {url, ...options}; return json({mode:"LAB_ONLY", id:"engine-a", result:"deleted"}); };
  await deleteEngineHub("token", "engine-a", "raison", "391a568f-bec0-4924-badd-94c5fa0b8caa");
  assert.equal(request.url, "/api/v1/engine/hubs/delete");
  assert.equal(request.headers["Idempotency-Key"], "391a568f-bec0-4924-badd-94c5fa0b8caa");
  assert.deepEqual(JSON.parse(request.body), {id:"engine-a",name:"engine-a"});
  globalThis.fetch = async () => json({mode:"LAB_ONLY", id:"other", result:"deleted"});
  await assert.rejects(deleteEngineHub("token", "engine-a", "raison", "key"), /unexpected/);
});

test("déconnexion : cible et clé restent liées à la génération", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const target = {hubId:"lab", portId:1, generation:"a".repeat(32)};
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({url, options});
    return url.endsWith("session-targets") ? json({mode:"LAB_ONLY", organization:"org-lab", sessions:[target]}) : json({mode:"LAB_ONLY", id:"lab", result:"replayed"});
  };
  assert.deepEqual(await sessionTargets("token", "org-lab"), [target]);
  const key = "391a568f-bec0-4924-badd-94c5fa0b8caa";
  await disconnectSession("token", target, "Déconnexion de contrôle — cible périmée", key);
  await disconnectSession("token", target, "Déconnexion de contrôle — cible périmée", key);
  assert.equal(requests[1].options.headers["Idempotency-Key"], key);
  assert.equal(requests[1].options.body, requests[2].options.body);
  assert.deepEqual(JSON.parse(requests[1].options.body), {...target,reason:"Déconnexion de contrôle — cible périmée"});
  assert.equal(requests[1].options.headers["X-Action-Reason"],undefined);
  globalThis.fetch = async () => json({mode:"LAB_ONLY", organization:"other", sessions:[target]});
  await assert.rejects(sessionTargets("token", "org-lab"), /unexpected/);
});


test("les droits affichés viennent du serveur et restent fermés sans configuration", async t => {
  assert.equal(canUse(undefined, "engine.hub.create", true), false);
  assert.equal(canUse(capabilities, "simulate.hub.create"), false);
  const admin = {...capabilities, role:"admin", permissions:["observe", "engine.hub.create"], engineControlConfigured:false};
  assert.equal(canUse(admin, "engine.hub.create", true), false);
  assert.equal(canUse({...admin, engineControlConfigured:true}, "engine.hub.create", true), true);
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async url => url.endsWith("/health") ? json({mode:"LAB_ONLY",engineState:"unavailable"}) : url.endsWith("/hubs") ? json({organization:"org-lab",hubs:[]}) : url.endsWith("/audit") ? json({entries:[]}) : json({...capabilities, organization:"other"});
  await assert.rejects(loadDashboard("token"), /unexpected/);
});


test("refuse les sessions et ports moteur incohérents avant affichage", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const counters = {received:"1",receivedBytes:"60",forwarded:"1",forwardedBytes:"60",dropped:"0",rateLimited:"0",macFlaps:"0"};
  const snapshot = {version:2, mode:"LAB_ONLY", organization:"org-lab", engineState:"available", hubs:[{id:"hub-a",ports:[{id:1,state:"connected"}],counters}], sessions:[{hubId:"hub-a",portId:1,state:"connected"}]};
  globalThis.fetch = async url => url.endsWith("/health") ? json({mode:"LAB_ONLY",engineState:"available"}) : url.endsWith("/hubs") ? json({organization:"org-lab",hubs:[]}) : url.endsWith("/audit") ? json({entries:[]}) : url.endsWith("/capabilities") ? json(capabilities) : url.endsWith("/providers") ? json(inventory) : json(snapshot);
  assert.deepEqual((await loadDashboard("token")).engine, snapshot);
  snapshot.sessions[0].state = "disconnected";
  await assert.rejects(loadDashboard("token"), /unexpected/);
  snapshot.sessions[0].state = "connected"; snapshot.sessions[0].hubId = "other";
  await assert.rejects(loadDashboard("token"), /unexpected/);
  snapshot.sessions[0].hubId = "hub-a"; snapshot.sessions.push({...snapshot.sessions[0]});
  await assert.rejects(loadDashboard("token"), /unexpected/);
  snapshot.sessions.length = 0;
  await assert.rejects(loadDashboard("token"), /unexpected/);
  snapshot.hubs[0].ports = null;
  await assert.rejects(loadDashboard("token"), /unexpected/);
});

test("enrôlement : reprise et réponse liée au client et à son organisation", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const input = {hubId:"hub-a",portId:1,vlanId:1,clientId:"client-a",mac:"02:00:00:00:00:01",certificateThumbprint:"a".repeat(64),certificateDerBase64:"public",acl:[{fromPort:1,toPort:2}]};
  let sent;
  globalThis.fetch = async (url, options) => { sent = {url, ...options}; return json({mode:"LAB_ONLY",organization:"org-lab",clientId:"client-a",state:"applied",revision:3}); };
  assert.deepEqual(await enrollClient("token", "org-lab", input, "raison", "key"), {state:"applied", revision:3});
  assert.equal(sent.url, "/api/v1/enrollments"); assert.equal(sent.headers["Idempotency-Key"], "key"); assert.deepEqual(JSON.parse(sent.body), input);
  globalThis.fetch = async () => new Response(JSON.stringify({mode:"LAB_ONLY",organization:"org-lab",clientId:"client-a",state:"requested",revision:0}), {status:202});
  assert.deepEqual(await enrollClient("token", "org-lab", input, "raison", "key"), {state:"requested", revision:0});
  globalThis.fetch = async () => new Response(JSON.stringify({mode:"LAB_ONLY",organization:"org-lab",clientId:"client-a",state:"applied",revision:3}), {status:202});
  await assert.rejects(enrollClient("token", "org-lab", input, "raison", "key"), /unexpected/);
  globalThis.fetch = async () => json({mode:"LAB_ONLY",organization:"autre",clientId:"client-a",state:"applied",revision:3});
  await assert.rejects(enrollClient("token", "org-lab", input, "raison", "key"), /unexpected/);
  globalThis.fetch = async () => new Response("", {status:503});
  await assert.rejects(enrollClient("token", "org-lab", input, "raison", "key"), /unavailable/);
});

test("confirmation et manifeste public gardent les données liées à la demande", async t => {
  const old = globalThis.fetch; t.after(() => {globalThis.fetch=old;});
  const input={hubId:"hub-a",portId:1,vlanId:10,clientId:"client-a",mac:"02:00:00:00:00:01",certificateThumbprint:"a".repeat(64),certificateDerBase64:"certificat-public",acl:[{fromPort:1,toPort:2}]};
  const options={profileId:"profile-a",displayName:"Client A",sid:"S-1-5-21-1-2-3-1000",localIp:"198.18.10.2",remoteIp:"198.18.10.1",remotePort:"4433",luid:"1",instanceId:"1".repeat(32),serverName:"lab.invalid",ca:"ca-publique"};
  let route;
  globalThis.fetch=async url=>{ route=url; return json({mode:"LAB_ONLY",organization:"org-lab",clientId:"client-a",state:"applied",revision:3}); };
  const result=await enrollClient("token", "org-lab", input, "raison", "same-key", true);
  assert.equal(route,"/api/v1/enrollments/confirm"); assert.equal(result.revision,3);
  const manifest=publicManifest("org-lab",input,result.revision,options,"B".repeat(64));
  assert.deepEqual(manifest, {Version:2, Revision:3, Organization:"org-lab", Profiles:[{Id:"profile-a", DisplayName:"Client A", AuthorizedSids:["S-1-5-21-1-2-3-1000"], Settings:{LOCAL_IP:"198.18.10.2", REMOTE_IP:"198.18.10.1", REMOTE_PORT:"4433", LUID:"1", INSTANCE_ID:"1".repeat(32), MAC:"020000000001", ORGANIZATION:"org-lab", HUB:"hub-a", PORT:"1", VLAN:"10", SERVER_NAME:"lab.invalid", ROOT_SHA256:"B".repeat(64), CLIENT_SHA256:"A".repeat(64)}, CertificateDerBase64:"certificat-public", CaDerBase64:"ca-publique"}]});
  assert.equal(publicManifest("org-lab",input,3,{...options,l3Required:true},"B".repeat(64)).Profiles[0].L3Required,true);
  assert.throws(()=>publicManifest("org-lab",input,3,{...options,remoteIp:"10.0.0.1"},"B".repeat(64)),/invalid_manifest/);
  assert.throws(()=>publicManifest("org-lab",input,0,options,"B".repeat(64)),/invalid_manifest/);
  assert.throws(()=>publicManifest("org-lab",input,3,{...options,sid:"S-1-1-0"},"B".repeat(64)),/invalid_manifest/);
  globalThis.fetch=async ()=>json({mode:"LAB_ONLY",organization:"org-lab",clientId:"client-a",state:"requested",revision:0});
  await assert.rejects(enrollClient("token","org-lab",input,"raison","same-key",true),/unexpected/);
  globalThis.fetch=async ()=>new Response("",{status:409});
  await assert.rejects(enrollClient("token","org-lab",input,"raison","same-key",true),/conflict/);
  globalThis.fetch=async ()=>json({mode:"LAB_ONLY",sha256:"B".repeat(64)});
  assert.equal(await validatePublicCa("token","public"),"B".repeat(64));
});

test("lecture Web des sessions et droits L3 effectifs liés au moteur", async t => {
  const old = globalThis.fetch; t.after(() => { globalThis.fetch = old; });
  const session = {hubId:"hub-a", portId:1, generation:"a".repeat(32), certificateThumbprint:"b".repeat(64), state:"connected"};
  const listing = {mode:"LAB_ONLY", organization:"org-lab", revision:"3", sessions:[session]};
  let observedUrl = "";
  globalThis.fetch = async (url, options) => { observedUrl = url; assert.equal(options.cache,"no-store"); return json(listing); };
  assert.deepEqual(await listEffectiveSessions("org-lab"), {revision:"3", sessions:[session]});
  assert.equal(observedUrl,"/api/v1/engine/effective-sessions");
  listing.organization = "other";
  await assert.rejects(listEffectiveSessions("org-lab"), /unexpected/);
  listing.organization = "org-lab"; listing.sessions.push({...session});
  await assert.rejects(listEffectiveSessions("org-lab"), /unexpected/);
  listing.sessions.pop();
  listing.sessions[0] = {...session, certificateThumbprint:null};
  await assert.rejects(listEffectiveSessions("org-lab"), /unexpected/);
  listing.sessions[0] = session;
  const document = Buffer.from('{"version":2,"lab_only":true}');
  const policySha256 = createHash("sha256").update(document).digest("hex");
  const grant = {mode:"LAB_ONLY", organization:"org-lab", hubId:"hub-a", portId:1,
    certificateSha256:session.certificateThumbprint, revision:"3", generation:session.generation,
    policySha256, policyDocumentBase64:document.toString("base64"), policySignatureBase64:Buffer.alloc(64).toString("base64"), routes:[{prefix:"10.20.1.0/24",next_hop:"10.1.0.1"}], dns:[]};
  globalThis.fetch = async (url, options) => { observedUrl = url; assert.equal(options.cache,"no-store"); return json(grant); };
  assert.deepEqual(await readEffectiveL3("org-lab","3",session), {revision:"3",policySha256,routes:[{prefix:"10.20.1.0/24",nextHop:"10.1.0.1"}],dns:[]});
  assert.match(observedUrl,/\/engine\/effective-l3\?hubId=hub-a&portId=1&certificateSha256=/);
  grant.generation = "d".repeat(32);
  await assert.rejects(readEffectiveL3("org-lab","3",session), /unexpected/);
  globalThis.fetch = async () => new Response("",{status:403});
  assert.equal(await readEffectiveL3("org-lab","3",session),null);
});

test("planification : cible relue, idempotence et refus fermés", async t => {
  const old = globalThis.fetch; t.after(() => { globalThis.fetch = old; });
  const session = {hubId:"hub-a",portId:1,generation:"a".repeat(32),certificateThumbprint:"b".repeat(64),state:"connected"};
  const doc = Buffer.from('{"version":2,"lab_only":true}');
  const policySha256 = createHash("sha256").update(doc).digest("hex");
  const listing = {mode:"LAB_ONLY",organization:"org-lab",revision:"3",sessions:[session]};
  const grant = {mode:"LAB_ONLY",organization:"org-lab",hubId:"hub-a",portId:1,certificateSha256:session.certificateThumbprint,revision:"3",generation:session.generation,policySha256,policyDocumentBase64:doc.toString("base64"),policySignatureBase64:Buffer.alloc(64).toString("base64"),routes:[{prefix:"10.20.1.0/24",next_hop:"10.1.0.1"}],dns:[{suffix:"internal.example",servers:["10.20.1.53"]}]};
  const summary = {revision:"3",policySha256,routes:[{prefix:"10.20.1.0/24",nextHop:"10.1.0.1"}],dns:[{suffix:"internal.example",servers:["10.20.1.53"]}]};
  const context = {csrf:"csrf",organization:"org-lab",capabilities:{...capabilities,role:"admin",permissions:["engine.provider.plan"]},inventory:structuredClone(inventory),isCurrent:()=>true};
  const selection = {session,revision:"3",grant:summary};
  const fields = {providerId:"provider-a",protocol:"quic",routes:["10.20.1.0/24"],dnsSuffixes:["internal.example"],reason:"essai lab"};
  let currentList=structuredClone(listing), currentGrant=structuredClone(grant), posts=[];
  globalThis.fetch = async (url, options) => {
    if (url === "/api/v1/engine/effective-sessions") return json(currentList);
    if (String(url).startsWith("/api/v1/engine/effective-l3?")) return currentGrant === null ? new Response("",{status:403}) : json(currentGrant);
    if (url === "/api/v1/engine/providers/plan") { posts.push(options); return new Response(JSON.stringify({mode:"LAB_ONLY",organization:"org-lab",result:"unavailable",reason:"planner_or_verified_inputs_unavailable",fallback:false}),{status:503}); }
    throw new Error("unexpected fetch");
  };
  const attempt=new ProviderPlanAttempt();
  for (const invalid of [ {...fields,routes:[]}, {...fields,routes:["10.30.0.0/16"]}, {...fields,dnsSuffixes:[]}, {...fields,protocol:"wireguard"} ]) await assert.rejects(attempt.submit(context,selection,invalid));
  await assert.rejects(attempt.submit({...context,inventory:{...inventory,fallback:true}},selection,fields));
  await assert.rejects(attempt.submit({...context,capabilities:{...context.capabilities,role:"auditor"}},selection,fields));
  assert.equal(posts.length,0);
  assert.equal(await attempt.submit(context,selection,fields),"unavailable");
  assert.equal(await attempt.submit(context,selection,fields),"unavailable");
  assert.equal(posts[0].headers["Idempotency-Key"],posts[1].headers["Idempotency-Key"]);
  assert.deepEqual(JSON.parse(posts[0].body),{providerId:"provider-a",protocol:"quic",layer:"L3",routes:fields.routes,dnsSuffixes:fields.dnsSuffixes,target:{hubId:"hub-a",portId:1,generation:session.generation}});
  assert.equal(posts[0].headers["X-KVPN-CSRF"],"csrf");
  assert.equal(await attempt.submit(context,selection,{...fields,reason:"autre motif"}),"unavailable");
  assert.notEqual(posts[1].headers["Idempotency-Key"],posts[2].headers["Idempotency-Key"]);
  for (const change of [
    () => {currentList.sessions[0].generation="d".repeat(32);},
    () => {currentList.revision="4";},
    () => {currentList.organization="org-other";},
    () => {currentGrant=null;},
    () => {currentGrant.generation="d".repeat(32);},
    () => {currentGrant.organization="org-other";},
    () => {currentGrant.certificateSha256="c".repeat(64);},
    () => {currentGrant.revision="4";},
    () => {currentGrant.policySha256="0".repeat(64);},
    () => {currentGrant.routes[0].next_hop="10.1.0.2";},
    () => {currentGrant.routes.push({...currentGrant.routes[0]});},
    () => {currentGrant.policySignatureBase64="";},
  ]) {
    currentList=structuredClone(listing); currentGrant=structuredClone(grant); change();
    await assert.rejects(attempt.submit(context,selection,fields));
  }
  assert.equal(posts.length,3);
  currentList=structuredClone(listing); currentGrant=structuredClone(grant);
  await assert.rejects(attempt.submit({...context,isCurrent:()=>false},selection,fields));
  assert.equal(posts.length,3);
  let releaseGrant, enteredGrant;
  const entered = new Promise(resolve => { enteredGrant = resolve; });
  const gate = new Promise(resolve => { releaseGrant = resolve; });
  const immediateFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    if (String(url).startsWith("/api/v1/engine/effective-l3?")) { enteredGrant(); await gate; }
    return immediateFetch(url, options);
  };
  let current = true;
  const pending = attempt.submit({...context,isCurrent:()=>current},selection,fields);
  await entered;
  current = false;
  releaseGrant();
  await assert.rejects(pending);
  assert.equal(posts.length,3);
});

test("Speed8 : port Wintun local et session TLS distante sont distincts et cohérents", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const counters = {received:"1",receivedBytes:"60",forwarded:"1",forwardedBytes:"60",dropped:"0",rateLimited:"0",macFlaps:"0"};
  const valid = {version:2,mode:"LAB_ONLY",organization:"org-lab",engineState:"available",connectedClients:1,
    hubs:[{id:"speed8-l3",ports:[{id:800,state:"connected"},{id:801,state:"connected"}],counters}],
    sessions:[{hubId:"speed8-l3",portId:801,state:"connected",role:"client",transport:"tls_tcp"}],
    localPorts:[{hubId:"speed8-l3",portId:800,type:"local_wintun"}]};
  let snapshot=structuredClone(valid);
  globalThis.fetch = async url => url.endsWith("/health") ? json({mode:"LAB_ONLY",engineState:"available"}) : url.endsWith("/hubs") ? json({organization:"org-lab",hubs:[]}) : url.endsWith("/audit") ? json({entries:[]}) : url.endsWith("/capabilities") ? json(capabilities) : url.endsWith("/providers") ? json(inventory) : json(snapshot);
  const engine=(await loadDashboard("token")).engine;
  assert.deepEqual(engine,valid); assert.equal(engine.sessions.length,1); assert.equal(engine.connectedClients,1); assert.equal(engine.localPorts[0].portId,800);
  snapshot=structuredClone(valid); snapshot.sessions[0].transport="wss_data";
  assert.equal((await loadDashboard("token")).engine.sessions[0].transport,"wss_data");
  for (const mutate of [
    s=>s.localPorts.push({...s.localPorts[0]}), s=>s.localPorts[0].portId=801,
    s=>s.localPorts[0].portId=999, s=>s.localPorts[0].hubId="other", s=>s.localPorts[0].type="other",
    s=>s.hubs[0].ports[0].state="disconnected", s=>s.mode="PREPRODUCTION_CANDIDATE",
    s=>s.localPorts={}, s=>s.localPorts=[], s=>s.connectedClients=2,
  ]) { snapshot=structuredClone(valid); mutate(snapshot); await assert.rejects(loadDashboard("token"), /unexpected/); }
  snapshot=structuredClone(valid); snapshot.hubs[0].ports.shift(); snapshot.localPorts=null;
  assert.deepEqual((await loadDashboard("token")).engine,snapshot);
});
