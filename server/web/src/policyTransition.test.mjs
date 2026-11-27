import {test} from "node:test";
import assert from "node:assert/strict";
import {applyPublishedPolicy,confirmReviewedLocalRights,parseTransitionRecovery,readTransitionRecovery,parseTransitionReview,parseTransitionResult,transitionPost,TransitionRefused} from "./policyTransition.ts";
const h="A".repeat(64),id="a".repeat(32);
const review={ok:true,reviewId:id,confirmationSha256:h,policyRevision:3,oldConfigSha256:h,newConfigSha256:"B".repeat(64),serviceInterruptionRequired:true,applied:false,automaticRollbackAfterStart:false};
const result={ok:true,applied:true,policyRevision:3,serviceState:"Running",engineVerified:true,vpnTrafficQualified:false,replayJournalsRestored:false};
test("ordinary rights confirmation delegates only an explicitly approved, verified publication", async () => {
 const request = [];
 const publication = {policySha256:h,historyPath:"fixture"};
 const post = response => async (path,body) => { request.push({path,body}); return response; };
 assert.equal(await confirmReviewedLocalRights(h,h,post({...publication,serverApplication:"pending"}),true),true);
 assert.deepEqual(request.pop(),{path:"local-rights/confirm",body:{confirmationSha256:h,applyToEngine:true}});
 assert.equal(await confirmReviewedLocalRights(h,h,post(publication),true),false);
 assert.equal(await confirmReviewedLocalRights(h,h,post(publication)),false);
 assert.deepEqual(request.pop().body,{confirmationSha256:h});
 assert.equal(await confirmReviewedLocalRights(h,h,post(publication),true,true),false);
 assert.deepEqual(request.pop().body,{confirmationSha256:h,applyToEngine:true,startWhenStopped:true});
 assert.equal(await confirmReviewedLocalRights(h,h,post(publication),true,false,true),false);
 assert.deepEqual(request.pop().body,{confirmationSha256:h,applyToEngine:true,acceptPhysicalBridgeMembership:true});
 await assert.rejects(confirmReviewedLocalRights(h,h,post(publication),false,false,true),/invalid_application_consent/);
 await assert.rejects(confirmReviewedLocalRights(h,h,post(publication),false,true),/invalid_application_consent/);
 await assert.rejects(confirmReviewedLocalRights(h,h,post({...publication,serverApplication:"pending"})),/publication_unconfirmed/);
 await assert.rejects(confirmReviewedLocalRights(h,h,post({...publication,serverApplication:"applied"}),true),/publication_unconfirmed/);
 await assert.rejects(confirmReviewedLocalRights(h,h,post({...publication,policySha256:"B".repeat(64)}),true),/publication_unconfirmed/);
});
test("accepts only the reviewed exact revision and interruption contract",()=>{assert.equal(parseTransitionReview(review,3).reviewId,id);for(const p of [{policyRevision:4},{serviceInterruptionRequired:false},{automaticRollbackAfterStart:true},{applied:true},{confirmationSha256:"bad"}])assert.throws(()=>parseTransitionReview({...review,...p},3));});
test("result never asserts qualified traffic or restored replay journals",()=>{assert.equal(parseTransitionResult(result,3).engineVerified,true);for(const p of [{policyRevision:4},{vpnTrafficQualified:true},{replayJournalsRestored:true},{serviceState:"Stopped",engineVerified:true},{applied:false}])assert.throws(()=>parseTransitionResult({...result,...p},3));});
test("a saved transition needs an exact engine observation before it is applied", () => {
 const pending = {...result, policySha256:h, configurationWritten:true, applied:false, applicationState:"pending", engineVerified:false, serviceState:"Stopped"};
 assert.equal(parseTransitionResult(pending, 3, h).applicationState, "pending");
 const confirmed = {...pending, applied:true, applicationState:"applied", serviceState:"Running", engineVerified:true};
 assert.equal(parseTransitionResult(confirmed, 3, h).applicationState, "applied");
 assert.throws(() => parseTransitionResult({...pending, applied:true}, 3, h));
 assert.throws(() => parseTransitionResult({...confirmed, policySha256:undefined}, 3));
 assert.throws(() => parseTransitionResult(confirmed, 3, "B".repeat(64)));
 assert.equal(parseTransitionResult({...result, engineVerified:false, serviceState:"Stopped"}, 3).applicationState, "pending");
 assert.equal(parseTransitionResult(result, 3).applicationState, "pending");
});
test("confirm is explicit and preserves same-origin authentication and refusal detail",async()=>{const original=globalThis.fetch;let seen;try{globalThis.fetch=async(url,options)=>{seen={url,options};return Response.json({ok:false,manualReviewRequired:true,reason:"policy_transition_failed"},{status:409});};await assert.rejects(transitionPost("confirm","fixture-token","Motif test",{reviewId:id,confirmationSha256:h,acceptInterruption:true}),e=>e instanceof TransitionRefused&&e.status===409&&e.detail.manualReviewRequired===true);assert.equal(seen.url,"/api/v1/engine-setup/policy/confirm");assert.equal(seen.options.credentials,"same-origin");assert.equal(seen.options.headers.Authorization,"Bearer fixture-token");assert.equal(JSON.parse(seen.options.body).acceptInterruption,true);}finally{globalThis.fetch=original;}});
test("recovery distinguishes clear state and unresolved transition without inferring start",()=>{const op={operationId:`transition-${id}`,startMayHaveBeenAttempted:false,manualReviewRequired:true,replayJournalsMustNotBeRestored:true};assert.deepEqual(parseTransitionRecovery({manualReviewRequired:false,operations:[]}),{manualReviewRequired:false,operations:[]});assert.deepEqual(parseTransitionRecovery({manualReviewRequired:true,operations:[op]}).operations,[op]);assert.equal(parseTransitionRecovery({manualReviewRequired:true,operations:[{...op,startMayHaveBeenAttempted:true}]}).operations[0].startMayHaveBeenAttempted,true);for(const value of [{manualReviewRequired:false,operations:[op]},{manualReviewRequired:true,operations:[]},{manualReviewRequired:true,operations:[{...op,replayJournalsMustNotBeRestored:false}]},{manualReviewRequired:true,operations:[op,op]},{manualReviewRequired:true,operations:[{...op,operationId:"../other"}]}])assert.throws(()=>parseTransitionRecovery(value));});
test("recovery HTTP refusal stays unavailable and preserves authentication",async()=>{const original=globalThis.fetch;let seen;try{globalThis.fetch=async(url,options)=>{seen={url,options};return Response.json({manualReviewRequired:true,reason:"recovery_state_unavailable"},{status:409});};await assert.rejects(readTransitionRecovery("fixture-token"),/HTTP 409/);assert.equal(seen.url,"/api/v1/engine-setup/policy/recovery");assert.equal(seen.options.credentials,"same-origin");assert.equal(seen.options.headers.Authorization,"Bearer fixture-token");}finally{globalThis.fetch=original;}});

test("applying a publication pins the exact policy, anchor, checkpoint and engine observation", async () => {
 const original = globalThis.fetch;
 const target = {organizationId:"org",authorityId:"authority",revision:3,policySha256:h,trustSha256:"c".repeat(64)};
 const checkpointSha256 = "d".repeat(64);
 let alterCheckpoint = false;
 let alterEngine = false;
 const calls = [];
 try {
  globalThis.fetch = async (url, options) => {
   const route = url.split("/").pop();
   calls.push(route);
   if (route === "recovery") return Response.json({manualReviewRequired:false,operations:[]});
   if (route === "stage") return Response.json({ok:true,mode:"legacy"});
   const body = JSON.parse(options.body);
   if (route === "prepare") {
    assert.equal(body.expectedPolicySha256, target.policySha256);
    assert.equal(body.startWhenStopped, true);
    return Response.json({...review,policySha256:alterEngine?"e".repeat(64):h,startWhenStopped:true});
   }
   assert.equal(body.acceptInterruption, true);
   return Response.json({...result,policySha256:h});
  };
  const post = async (path, body) => {
   calls.push(path);
   if (path.endsWith("/prepare")) {
    assert.equal(body.expectedTrustSha256, target.trustSha256);
    assert.equal(body.expectedPolicySha256, target.policySha256);
    assert.equal(body.acceptSameMachineCustody, true);
    return {request:body,confirmationSha256:h,policySha256:alterCheckpoint?"e".repeat(64):h,
     trustSha256:target.trustSha256,checkpointSha256,signatureConsistent:true};
   }
   return {registered:true,chainVerified:true,policySha256:h,selection:{...target,checkpointSha256}};
  };
  alterCheckpoint = true;
  await assert.rejects(applyPublishedPolicy(target, "fixture", "test", post), /checkpoint_review_changed/);
  assert.deepEqual(calls.splice(0), ["stage","recovery","trust/place/prepare"]);
  alterCheckpoint = false;
  alterEngine = true;
  await assert.rejects(applyPublishedPolicy(target, "fixture", "test", post), /engine_policy_changed/);
  assert.deepEqual(calls.splice(0), ["stage","recovery","trust/place/prepare","trust/place/confirm","prepare"]);
  alterEngine = false;
  assert.equal((await applyPublishedPolicy(target,"fixture","test",post)).engineVerified,true);
  assert.deepEqual(calls, ["stage","recovery","trust/place/prepare","trust/place/confirm","prepare","confirm"]);
 } finally { globalThis.fetch = original; }
});

test("indexed staging never places a checkpoint or falls back to restart", async () => {
 const original=globalThis.fetch;
 const target={organizationId:"org",authorityId:"authority",revision:3,policySha256:"a".repeat(64),trustSha256:"b".repeat(64)};
 let reply={ok:true,mode:"indexed",staged:true,applied:false,applicationState:"pending",engineVerified:false,policyRevision:3,policySha256:target.policySha256};
 let calls=0;
 try {
  globalThis.fetch=async (url)=>{calls++;assert.ok(url.endsWith("/stage"));return Response.json(reply);};
  const post=()=>{throw new Error("legacy checkpoint operation invoked");};
  assert.equal((await applyPublishedPolicy(target,"fixture","test",post)).applicationState,"pending");
  reply={...reply,applied:true,engineVerified:true,applicationState:"applied"};
  assert.equal((await applyPublishedPolicy(target,"fixture","test",post)).applicationState,"applied");
  reply={...reply,policySha256:"c".repeat(64)};
  await assert.rejects(applyPublishedPolicy(target,"fixture","test",post),/invalid_stage_response/);
  assert.equal(calls,3);
 } finally {globalThis.fetch=original;}
});

test("an indexed rights change forwards explicit session interruption consent only when given", async () => {
 const original=globalThis.fetch;
 const target={organizationId:"org",authorityId:"authority",revision:3,policySha256:"a".repeat(64),trustSha256:"b".repeat(64)};
 const requests=[];
 try {
  globalThis.fetch=async (url,options)=>{
   assert.ok(url.endsWith("/stage"));
   const request=JSON.parse(options.body);
   requests.push(request);
   const confirmed=request.acceptSessionInterruption===true;
   return Response.json({ok:true,mode:"indexed",staged:true,applied:confirmed,engineVerified:confirmed,
    applicationState:confirmed?"applied":"pending",sessionInterruptionRequired:!confirmed,
    policyRevision:3,policySha256:target.policySha256});
  };
  const post=()=>{throw new Error("legacy checkpoint operation invoked");};
  const pending=await applyPublishedPolicy(target,"fixture","change",post,false);
  assert.equal(pending.engineVerified,false);
  assert.equal(pending.sessionInterruptionRequired,true);
  assert.equal(Object.hasOwn(requests[0],"acceptSessionInterruption"),false);
  const applied=await applyPublishedPolicy(target,"fixture","change",post,false,true);
  assert.equal(applied.applicationState,"applied");
  assert.equal(requests[1].acceptSessionInterruption,true);
 }finally{globalThis.fetch=original;}
});

test("indexed recovery reports the durable hold separately from legacy manual review",()=>{
 const indexedPolicyChange={organizationId:"org",authorityId:"authority",policyRevision:"3",sessionsQuiesced:true};
 const state={manualReviewRequired:false,operations:[],indexedPolicyChange};
 assert.deepEqual(parseTransitionRecovery(state),state);
 assert.throws(()=>parseTransitionRecovery({...state,indexedPolicyChange:{...indexedPolicyChange,sessionsQuiesced:"true"}}));
 assert.throws(()=>parseTransitionRecovery({...state,indexedPolicyChange:{...indexedPolicyChange,authorityId:"../other"}}));
});
