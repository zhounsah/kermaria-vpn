import {test,before,after} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "vite";
let server,buildAdvanceReview,advancePublicationAvailable,localRightsPreview,newLocalBindingRequest;
before(async()=>{server=await createServer({server:{middlewareMode:true},appType:"custom",logLevel:"silent"});({buildAdvanceReview,advancePublicationAvailable}=await server.ssrLoadModule("/src/AuthorityLifecyclePanel.tsx"));
 ({localRightsPreview}=await server.ssrLoadModule("/src/LocalRightsPublicationReview.tsx"));
 ({newLocalBindingRequest}=await server.ssrLoadModule("/src/LocalRightsBindingEditor.tsx"));
});
after(async()=>{await server?.close();});
const hash=c=>c.repeat(64),now=1000;
test("a new local binding sends explicit topology and rule directions without modes",()=>{
 const draft={subjectId:"local:"+"1".repeat(32),portId:"61",vlanId:"7",sourceMac:"02:00:00:00:00:61",joinEthernetSegment:false,
  routerPortId:"80",neighborAddress:"10.44.0.61",fromPorts:[80],toPorts:[]};
 assert.deepEqual(newLocalBindingRequest(draft),{...draft,portId:61,vlanId:7,routerPortId:80});
 assert.deepEqual(newLocalBindingRequest({...draft,routerPortId:"",neighborAddress:""}),{...draft,portId:61,vlanId:7,routerPortId:null,neighborAddress:null});
});
test("the local-rights review displays new attachments and rejects malformed or out-of-scope additions",()=>{
 const subjectId="local:"+"1".repeat(32);
 const review={hubId:"hub",accountRevision:"3",baseRevision:2,changes:[{subjectId,username:"fixture",portId:61,previousModes:[],nextModes:["l3"]}],
  blockers:[],removedRules:[],addedRules:[{hubId:"hub",fromPort:61,toPort:80}],addedBindings:[{subjectId,portId:61,vlanId:7,
   sourceMac:"02:00:00:00:00:61",joinsEthernetSegment:false,routerPortId:80,neighborAddress:"10.44.0.61"}],
  review:{revision:3,expiresAt:2000,policySha256:hash("a"),confirmationSha256:hash("b")}};
 assert.deepEqual(localRightsPreview(review,"hub","3",2),review);
 assert.throws(()=>localRightsPreview({...review,addedRules:[{hubId:"other",fromPort:61,toPort:80}]},"hub","3",2),/invalid_review/);
 assert.throws(()=>localRightsPreview({...review,addedBindings:[{...review.addedBindings[0],vlanId:4095}]},"hub","3",2),/invalid_review/);
});
test("managed attachment, VLAN and IP ACL changes permit a review without local rights changes",()=>{
 const base={hubId:"hub",accountRevision:"3",baseRevision:2,changes:[],blockers:[],removedRules:[],addedRules:[],addedBindings:[],review:{revision:3,expiresAt:2000,policySha256:hash("a"),confirmationSha256:hash("b")}};
 const unchanged={bindingsChanged:0,bindingsRemoved:0,vlanSegmentsChanged:false,ipAclChanged:false};
 for(const change of [{bindingsChanged:1},{bindingsRemoved:2},{vlanSegmentsChanged:true},{ipAclChanged:true}]){
  const input={...base,managedChanges:{...unchanged,...change}};
  assert.deepEqual(localRightsPreview(input,"hub","3",2),input);
  assert.throws(()=>localRightsPreview({...input,review:null},"hub","3",2),/invalid_review/);
 }
 assert.throws(()=>localRightsPreview({...base,managedChanges:unchanged},"hub","3",2),/invalid_review/);
 for(const change of [{bindingsChanged:-1},{bindingsRemoved:1.2},{bindingsChanged:"1"},{ipAclChanged:"true"},{vlanSegmentsChanged:null}])
  assert.throws(()=>localRightsPreview({...base,managedChanges:{...unchanged,...change}},"hub","3",2),/invalid_review/);
 assert.throws(()=>localRightsPreview({...base,managedChanges:{...unchanged,ipAclChanged:true},review:{...base.review,policySha256:"invalid"}},"hub","3",2),/invalid_review/);
 assert.equal(localRightsPreview({...base,managedChanges:null,review:null},"hub","3",2).review,null);
});
function fixture(){return {authorityId:"auth",organizationId:"org",issuerPath:"C:\\issuer",publicKeyPath:"C:\\public",publicKeySha256:hash("a"),trustState:"registered",latestPublication:{historyPath:"C:\\history",revision:2,expiresAt:2000,policyAvailable:true,profileSha256:hash("b"),policySha256:hash("c"),chainVerified:false,policy:{version:2,labOnly:false,organizationId:"org",revision:2,issuedAt:900,expiresAt:2000,maxSessions:8,queueCapacity:8,bindings:[{certificateDer:[1],hubId:"hub",portId:1},{certificateDer:[2],hubId:"hub",portId:2}],subjectBindings:[{subjectSid:"S-1-5-21-1",hubId:"hub",portId:3}],rules:[{fromPort:1,toPort:3}],revokedSubjects:[],router:{interfaces:[{id:"route"}],permits:[],clientNetworks:[{certificateSha256:hash("d")},{certificateSha256:hash("e")}]},certificateModeGrants:[{hubId:"hub",certificateSha256:hash("d"),allowedModes:["l2"]}]}},independentTrust:{trustPath:"C:\\anchor",trustSha256:hash("f"),checkpoint:{revision:2,publicationSha256:hash("1")},publicKeySha256:hash("a"),pinsVerified:true,chainVerified:true,excludedAuthoritySha256:[],requiredRevokedSubjects:[]}};}
function harness(){const calls=[];return {calls,request:async(path,body)=>{calls.push({path,body});if(path==="revocation-review/hash")return {reviewSha256:hash("2"),completenessVerified:false};if(path==="hash")return {policySha256:hash("3")};if(path==="prepare")return {policySha256:hash("3"),confirmationSha256:hash("4")};throw new Error("unexpected_call");}};}
const translate=(fr)=>fr;
test("server capability must require a separate engine transition",()=>{assert.equal(advancePublicationAvailable({advanceAvailable:true,advanceAppliesEngine:false,engineTransitionRequiresReview:true}),true);for(const state of [null,{}, {advanceAvailable:false},{advanceAvailable:true},{advanceAvailable:true,advanceAppliesEngine:true,engineTransitionRequiresReview:true},{advanceAvailable:true,advanceAppliesEngine:false,engineTransitionRequiresReview:false}])assert.equal(advancePublicationAvailable(state),false);});
test("renewal prepares exact prior multiuser grants without confirming or applying",async()=>{const current=fixture(),before=structuredClone(current),h=harness();const review=await buildAdvanceReview({current,action:"renew",minutes:60,custodian:"custodian",scope:"review",owner:"owner",organizationName:"Organization",now,request:h.request,t:translate});assert.deepEqual(h.calls.map(c=>c.path),["revocation-review/hash","hash","prepare"]);assert.equal(review.request.publication.approval.operation,"ADVANCE");assert.deepEqual(review.request.publication.policy.bindings,before.latestPublication.policy.bindings);assert.deepEqual(review.request.publication.policy.subjectBindings,before.latestPublication.policy.subjectBindings);assert.deepEqual(review.request.publication.policy.rules,before.latestPublication.policy.rules);assert.deepEqual(review.request.publication.policy.router,before.latestPublication.policy.router);assert.deepEqual(current,before);assert.match(review.summary,/nouveaux droits ajoutés: 0/);});
test("explicit certificate revocation retains other grants and removes only matching network grant",async()=>{const current=fixture(),h=harness();const review=await buildAdvanceReview({current,action:"revoke",target:{label:"Certificate",kind:"certificate",sha256:hash("d")},minutes:60,custodian:"custodian",scope:"review",owner:"owner",organizationName:"Organization",now,request:h.request,t:translate});const policy=review.request.publication.policy;assert.deepEqual(policy.revokedSubjects,[hash("d")]);assert.equal(policy.bindings.length,2);assert.equal(policy.subjectBindings.length,1);assert.deepEqual(policy.router.clientNetworks,[{certificateSha256:hash("e")}]);assert.match(review.summary,/droits réseau retirés: 1/);});
test("mismatched checkpoint, expired margin, unverified trust and implicit renewal target fail before calls",async()=>{for(const mutate of [x=>x.independentTrust.checkpoint.revision=1,x=>x.latestPublication.expiresAt=1180,x=>x.independentTrust.chainVerified=false]){const current=fixture(),h=harness();mutate(current);await assert.rejects(buildAdvanceReview({current,action:"renew",minutes:60,custodian:"custodian",scope:"review",owner:"owner",organizationName:"Organization",now,request:h.request,t:translate}));assert.equal(h.calls.length,0);}const h=harness();await assert.rejects(buildAdvanceReview({current:fixture(),action:"renew",target:{label:"x",kind:"directory",sha256:hash("d")},minutes:60,custodian:"custodian",scope:"review",owner:"owner",organizationName:"Organization",now,request:h.request,t:translate}));assert.equal(h.calls.length,0);});

test("explicit recovery preserves every policy field and uses version 3 approval",async()=>{
 const current=fixture(),h=harness();current.latestPublication.expiresAt=900;current.latestPublication.policy.expiresAt=900;current.independentTrust.expired=true;
 current.latestPublication.policy.ethernetSegments=[{hubId:"hub",vlanId:3,bridge:{portId:1,interfaceId:"fixture"}}];
 current.latestPublication.policy.revokedSubjects=[hash("8")];
 const previous=structuredClone(current.latestPublication.policy);
 const review=await buildAdvanceReview({current,action:"recover",minutes:60,custodian:"custodian",scope:"review",owner:"owner",organizationName:"Organization",now,request:h.request,t:translate});
 assert.deepEqual(review.request.publication.policy,{...previous,revision:3,issuedAt:now,expiresAt:now+3600});
 assert.equal(review.request.publication.approval.operation,"RECOVER_EXPIRED");assert.equal(review.request.publication.approval.version,3);
 assert.deepEqual(review.request.publication.approval.baseCheckpoint,current.independentTrust.checkpoint);
 assert.deepEqual(h.calls.map(c=>c.path),["revocation-review/hash","hash","prepare"]);
});
test("recovery rejects valid, unverified and mismatched checkpoint histories",async()=>{
 for(const mutate of [x=>{x.independentTrust.expired=true;},x=>{x.latestPublication.expiresAt=900;},x=>{x.latestPublication.expiresAt=900;x.independentTrust.expired=true;x.independentTrust.checkpoint.revision=1;},x=>{x.latestPublication.expiresAt=900;x.independentTrust.expired=true;x.independentTrust.chainVerified=false;}]){
  const current=fixture(),h=harness();mutate(current);
  await assert.rejects(buildAdvanceReview({current,action:"recover",minutes:60,custodian:"custodian",scope:"review",owner:"owner",organizationName:"Organization",now,request:h.request,t:translate}));assert.equal(h.calls.length,0);
 }
});

test("freshness ADVANCE updates only the chosen hub and reviews effective before and after",async()=>{
 const current=fixture(),before=structuredClone(current),h=harness();
 current.latestPublication.policy.localAccountFreshness=[{hubId:"other",maxStaleSeconds:3},{hubId:"hub",maxStaleSeconds:7}];
 const prior=structuredClone(current.latestPublication.policy);
 const args={current,action:"freshness",freshnessEdit:{hubId:"hub",maxStaleSeconds:1},minutes:60,custodian:"custodian",scope:"review",owner:"owner",organizationName:"Organization",now,request:h.request,t:translate};
 const review=await buildAdvanceReview(args),policy=review.request.publication.policy;
 assert.deepEqual(policy,{...prior,revision:3,issuedAt:now,expiresAt:now+3600,localAccountFreshness:[{hubId:"other",maxStaleSeconds:3},{hubId:"hub",maxStaleSeconds:1}]});
 assert.equal(review.request.publication.approval.operation,"ADVANCE");assert.match(review.summary,/7 s → 1 s/);assert.match(review.summary,/nouveaux droits ajoutés: 0/);
 assert.deepEqual(h.calls.map(c=>c.path),["revocation-review/hash","hash","prepare"]);assert.deepEqual(h.calls[1].body,policy);assert.deepEqual(current.latestPublication.policy,prior);
 assert.equal(before.latestPublication.policy.localAccountFreshness,undefined);
});
test("first freshness setting uses configured organization hub or existing bindings and default 10",async()=>{
 for(const [hubId,configuredHubs] of [["new",[{id:"new",organizationId:"org"},{id:"foreign",organizationId:"other"}]],["hub",[]]]){
  const current=fixture(),h=harness(),prior=structuredClone(current.latestPublication.policy);
  const review=await buildAdvanceReview({current,action:"freshness",freshnessEdit:{hubId,maxStaleSeconds:10},configuredHubs,minutes:60,custodian:"c",scope:"s",owner:"o",organizationName:"Org",now,request:h.request,t:translate});
  assert.deepEqual(review.request.publication.policy,{...prior,revision:3,issuedAt:now,expiresAt:now+3600,localAccountFreshness:[{hubId,maxStaleSeconds:10}]});assert.match(review.summary,/10 s → 10 s/);
 }
});
test("freshness rejects invalid values, foreign hub, expired policy and edits on recovery before requests",async()=>{
 for(const [hubId,value,action,expired] of [["hub",0,"freshness",false],["hub",11,"freshness",false],["hub",1.5,"freshness",false],["foreign",2,"freshness",false],["hub",2,"freshness",true],["hub",2,"recover",true]]){
  const current=fixture(),h=harness();if(expired){current.latestPublication.expiresAt=900;current.latestPublication.policy.expiresAt=900;current.independentTrust.expired=true;}
  await assert.rejects(buildAdvanceReview({current,action,freshnessEdit:{hubId,maxStaleSeconds:value},configuredHubs:[{id:"foreign",organizationId:"other"}],minutes:60,custodian:"c",scope:"s",owner:"o",organizationName:"Org",now,request:h.request,t:translate}));assert.equal(h.calls.length,0);
 }
});
