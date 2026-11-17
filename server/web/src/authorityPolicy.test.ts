// This browser project does not depend on @types/node. Resolve the native test
// runner at runtime without adding Node declarations to the browser build.
const {default:test}=await import("node:"+"test");
const {default:assert}=await import("node:"+"assert/strict");
import {createServer} from "vite";
import {build} from "esbuild";
import {
 certificateBytes, certificateFingerprint, inspectReplacementCertificate,
 prepareNextPolicy, replaceClientCertificate,
} from "./authorityPolicy.ts";

async function fixture() {
 const old=[48,3,1,2,3],other=[48,3,4,5,6],next=[48,3,7,8,9];
 const oldHash=await certificateFingerprint(old),otherHash=await certificateFingerprint(other),nextHash=await certificateFingerprint(next);
 const binding=(certificateDer:number[],portId:number)=>({certificateDer,organizationId:"fixture",hubId:"hub",portId,vlanId:10,sourceMac:[2,0,0,0,0,portId],maxUnicastFramesPerSecond:16});
 const policy={organizationId:"fixture",revision:1,issuedAt:100,expiresAt:1000,maxSessions:2,queueCapacity:8,
  bindings:[binding(old,1),binding(other,2)],subjectBindings:[{subjectSid:"S-1-5-21-1",portId:4}],
  certificateModeGrants:[{hubId:"hub",certificateSha256:oldHash,allowedModes:["l2","l3"]},{hubId:"hub",certificateSha256:otherHash,allowedModes:["l2"]}],
  rules:[{fromPort:1,toPort:3},{fromPort:3,toPort:1}],revokedSubjects:["a".repeat(64)],
  router:{interfaces:[{portId:3,neighbors:[{address:"10.0.0.2",mac:[2,0,0,0,0,1]}]}],permits:[],clientNetworks:[
   {hubId:"hub",portId:1,certificateSha256:oldHash,routes:[{prefix:"10.0.1.0/24",nextHop:"10.0.0.1"}],dns:[]},
   {hubId:"hub",portId:2,certificateSha256:otherHash,routes:[],dns:[]},
   {hubId:"other-hub",portId:1,certificateSha256:oldHash,routes:[],dns:[]},
  ]}};
 return {policy,selector:{hubId:"hub",portId:1,sha256:oldHash},replacement:{certificateDer:next,certificateSha256:nextHash,subject:"fixture public leaf",notAfter:"2099-01-01T00:00:00Z"},oldHash,otherHash};
}

test("replacement changes only selected DER and its mode/network selectors, retaining other grants",async()=>{
 const {policy,selector,replacement}=await fixture(),before=structuredClone(policy);
 const renewed=prepareNextPolicy(policy,"fixture",1,200,200+604800).policy;
 const actual=await replaceClientCertificate(renewed,selector,replacement);
 const expected=structuredClone(renewed);
 expected.bindings[0].certificateDer=replacement.certificateDer;
 expected.certificateModeGrants[0].certificateSha256=replacement.certificateSha256;
 expected.router.clientNetworks[0].certificateSha256=replacement.certificateSha256;
 assert.deepEqual(actual,expected);
 assert.deepEqual(actual.certificateModeGrants[0].allowedModes,["l2","l3"]);
 assert.deepEqual(actual.bindings[1],before.bindings[1]);
 assert.deepEqual(actual.revokedSubjects,before.revokedSubjects);
 assert.deepEqual(policy,before);
 assert.equal(actual.revision,2);
});

// Opt-in local rendering only: all API responses and public DER are fixtures.
const {default:nativeProcess}=await import("node:"+"process");
test("replacement UI resets the actual file input and bounds policy lifetime in FR/EN",{skip:!nativeProcess.env.KVP_PLAYWRIGHT_MODULE,timeout:45000},async()=>{
 const {pathToFileURL}=await import("node:"+"url"),{createServer:httpServer}=await import("node:"+"http"),{Buffer}=await import("node:"+"buffer");
 const {chromium}=await import(pathToFileURL(nativeProcess.env.KVP_PLAYWRIGHT_MODULE).href);
 const contents='import React from"react";import{createRoot}from"react-dom/client";import Panel from"./src/AuthorityLifecyclePanel.tsx";import{LanguageProvider}from"./src/i18n.tsx";import"./src/styles.css";createRoot(document.getElementById("root")).render(<LanguageProvider><Panel organizations={[{id:"fixture",name:"Fixture"}]} token="" disabled={false} administrator="owner" onInitialPublication={()=>{}}/></LanguageProvider>);';
 const bundle=await build({stdin:{contents,resolveDir:nativeProcess.cwd(),loader:"tsx"},bundle:true,write:false,format:"esm",jsx:"automatic",outdir:"in-memory-only",logLevel:"silent"});
 const server=httpServer((req:any,res:any)=>{
  const ext=req.url==="/qa.js"?".js":req.url==="/qa.css"?".css":null;
  if(ext){res.setHeader("Content-Type",ext===".js"?"application/javascript":"text/css");res.end(bundle.outputFiles!.find(f=>f.path.endsWith(ext))?.text??"");}
  else{res.setHeader("Content-Type","text/html");res.end('<!doctype html><title>Kermaria replacement QA</title><link rel="stylesheet" href="/qa.css"><div id="root"></div><script type="module" src="/qa.js"></script>');}
 });
 await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));let browser:any;
 try{
  browser=await chromium.launch({headless:true,...(nativeProcess.env.KVP_BROWSER_EXE?{executablePath:nativeProcess.env.KVP_BROWSER_EXE}:{})});
  for(const language of ["fr","en"]){
   const {policy,selector,replacement}=await fixture(),now=Math.floor(Date.now()/1000),hash=(c:string)=>c.repeat(64);
   policy.issuedAt=now-60;policy.expiresAt=now+3600;
   const authority={authorityId:"authority-a",organizationId:"fixture",issuerPath:"C:\\fixture\\issuer",publicKeyPath:"C:\\fixture\\public",publicKeySha256:hash("b"),trustState:"registered",
    latestPublication:{historyPath:"C:\\fixture\\history",revision:1,expiresAt:now+3600,policyAvailable:true,profileSha256:hash("c"),policySha256:hash("d"),policy},
    independentTrust:{trustPath:"C:\\fixture\\anchor",trustSha256:hash("e"),checkpoint:{revision:1,publicationSha256:hash("f")},publicKeySha256:hash("b"),pinsVerified:true,chainVerified:true,excludedAuthoritySha256:[],requiredRevokedSubjects:[]}};
   const page=await browser.newPage({viewport:{width:1200,height:1000}}),calls:{path:string;body:any}[]=[],errors:string[]=[];let shortCertificate=false;
   page.setDefaultTimeout(6000);page.on("pageerror",(e:Error)=>errors.push(e.message));
   await page.addInitScript(({language,now}:{language:string;now:number})=>{localStorage.setItem("kermaria.console.language.v1",language);Date.now=()=>now*1000;},{language,now});
   await page.route("**/api/v1/**",async(route:any)=>{
    const path=new URL(route.request().url()).pathname,body=route.request().method()==="POST"?route.request().postDataJSON():null;calls.push({path,body});let response:any;
    if(path.endsWith("/policy-authoring/state"))response={authorities:[authority,{...authority,authorityId:"authority-b"}],unavailable:[],advanceAvailable:true,advanceAppliesEngine:false,engineTransitionRequiresReview:true};
    else if(path.endsWith("/policy-authoring/context"))response={owner:"owner"};
    else if(path.endsWith("/engine-setup/policy/recovery"))response={manualReviewRequired:false,operations:[]};
    else if(path.endsWith("/certificate/import")||path.endsWith("/certificate/select"))response={...replacement,notAfter:new Date((now+(shortCertificate?300:604800))*1000).toISOString(),chainValidated:false,certificateModeGranted:false};
    else if(path.endsWith("/revocation-review/hash"))response={reviewSha256:hash("1"),completenessVerified:false};
    else if(path.endsWith("/policy-authoring/hash"))response={policySha256:hash("2")};
    else if(path.endsWith("/policy-authoring/prepare"))response={policySha256:hash("2"),confirmationSha256:hash("3")};
    else throw new Error("unexpected API: "+path);
    await route.fulfill({status:200,contentType:"application/json",body:JSON.stringify(response)});
   });
   const t=(fr:string,en:string)=>language==="fr"?fr:en;
   const authoritySelect=()=>page.getByLabel(t("Autorité","Authority")),action=()=>page.getByLabel("Action"),binding=()=>page.getByLabel(t("Liaison certificat existante","Existing certificate binding"));
   const file=()=>page.getByLabel(t("Nouveau certificat public DER","New public DER certificate")),inspect=()=>page.getByRole("button",{name:t("Vérifier le certificat de remplacement","Inspect replacement certificate"),exact:true});
   const upload=async()=>{await file().setInputFiles({name:"replacement.der",mimeType:"application/pkix-cert",buffer:Buffer.from(replacement.certificateDer)});assert.equal(await file().evaluate((input:HTMLInputElement)=>input.files?.[0]?.name),"replacement.der");};
   const empty=async()=>{assert.equal(await file().evaluate((input:HTMLInputElement)=>input.files?.length),0);assert.equal(await inspect().isDisabled(),true);};
   const inspectSelected=async(suffix:string)=>{const response=page.waitForResponse((r:any)=>r.url().endsWith(suffix));await inspect().click();await response;await page.getByText(t("Nouveau SHA-256:","New SHA-256:"),{exact:false}).waitFor();};
   await page.goto("http://127.0.0.1:"+server.address().port+"/");await authoritySelect().selectOption("authority-a");await action().selectOption("replace_certificate");await binding().selectOption({index:1});
   await upload();await binding().selectOption({index:2});await empty();await upload();await inspectSelected("/certificate/import");
   await action().selectOption("renew");await action().selectOption("replace_certificate");await binding().selectOption({index:1});await empty();
   await upload();await authoritySelect().selectOption("authority-b");await binding().selectOption({index:1});await empty();
   await upload();await page.getByText(t("Avancé : fichier déjà sur le serveur","Advanced: file already on server"),{exact:true}).click();
   await page.getByLabel(t("Chemin du certificat public de remplacement","Replacement public certificate path")).fill("C:\\fixture\\public-b.der");
   assert.equal(await file().evaluate((input:HTMLInputElement)=>input.files?.length),0);await inspectSelected("/certificate/select");
   assert.equal(calls.at(-1)!.path.endsWith("/certificate/select"),true);assert.equal(calls.at(-1)!.body.certificatePath,"C:\\fixture\\public-b.der");
   await upload();assert.equal(await page.getByLabel(t("Chemin du certificat public de remplacement","Replacement public certificate path")).inputValue(),"");
   await inspectSelected("/certificate/import");assert.equal(calls.at(-1)!.path.endsWith("/certificate/import"),true);
   shortCertificate=true;
   const duration=()=>page.getByLabel(t("Validité en minutes","Validity in minutes"));await duration().fill("4");await inspectSelected("/certificate/import");
   await page.getByLabel(t("Je confirme que l’ancien certificat perdra","I confirm that the previous certificate will lose"),{exact:false}).check();
   await page.getByLabel(t("Dépositaire","Custodian"),{exact:true}).fill("custodian");await page.getByLabel(t("Périmètre de revue des révocations","Revocation review scope"),{exact:true}).fill("fixture expiry review");
   const prepare=()=>page.getByRole("button",{name:t("Préparer la revue","Prepare review"),exact:true}).last();
   await duration().fill("60");const before=calls.length;await prepare().click();
   await page.getByText(t("Choisissez une durée de politique compatible","Choose a policy duration compatible"),{exact:false}).waitFor();assert.equal(calls.length,before);
   await duration().fill("5");await prepare().click();await page.getByRole("heading",{name:t("Vérifier la publication","Review publication"),exact:true}).waitFor();
   const request=calls.find(c=>c.path.endsWith("/policy-authoring/prepare"))!.body;
   assert.equal(request.publication.policy.expiresAt,now+300);assert.equal(request.publication.policy.bindings[0].portId,selector.portId);
   assert.equal(calls.some(c=>c.path.endsWith("/confirm")),false);assert.deepEqual(errors,[]);await page.close();
  }
 }finally{await browser?.close();await new Promise<void>(resolve=>server.close(()=>resolve()));}
});

test("replacement reads base64 DER snapshots and preserves unrelated bindings",async()=>{
 const {policy,selector,replacement}=await fixture();
 const base64Policy={...policy,bindings:policy.bindings.map(b=>({...b,certificateDer:btoa(String.fromCharCode(...b.certificateDer))}))};
 const actual=await replaceClientCertificate(base64Policy,selector,replacement);
 assert.deepEqual(actual.bindings[0].certificateDer,replacement.certificateDer);
 assert.deepEqual(actual.bindings[1],base64Policy.bindings[1]);
 assert.deepEqual(certificateBytes(base64Policy.bindings[0].certificateDer),policy.bindings[0].certificateDer);
});

test("replacement policy expiry must be before or exactly at certificate expiry",async(t:any)=>{
 const fixedNow=Date.UTC(2030,0,1);t.mock.method(Date,"now",()=>fixedNow);
 const {policy,selector,replacement}=await fixture();
 const notAfter=fixedNow+60000,leaf={...replacement,notAfter:new Date(notAfter).toISOString()};
 for(const expiresAt of [notAfter/1000-1,notAfter/1000]){
  const candidate={...policy,issuedAt:fixedNow/1000,expiresAt};
  const result=await replaceClientCertificate(candidate,selector,leaf);
  assert.equal(result.expiresAt,expiresAt);
 }
 await assert.rejects(replaceClientCertificate({...policy,expiresAt:notAfter/1000+1},selector,leaf),/policy_exceeds_certificate_validity/);
 for(const expiresAt of [NaN,Infinity,-1,0,1.5,"1000",Number.MAX_SAFE_INTEGER,Number.MAX_SAFE_INTEGER+1])
  await assert.rejects(replaceClientCertificate({...policy,expiresAt:expiresAt as number},selector,replacement),/invalid_policy_expiry/);
});

test("unknown, mismatched and ambiguous binding selections are refused",async()=>{
 const {policy,selector,replacement}=await fixture();
 for(const change of [{portId:99},{hubId:"unknown"},{sha256:"b".repeat(64)}])
  await assert.rejects(replaceClientCertificate(policy,{...selector,...change},replacement));
 await assert.rejects(replaceClientCertificate({...policy,bindings:[...policy.bindings,structuredClone(policy.bindings[0])]},selector,replacement));
 const otherPort={...structuredClone(policy.bindings[0]),portId:99,sourceMac:[2,0,0,0,0,99]};
 const ambiguous={...policy,bindings:[...policy.bindings,otherPort]},before=structuredClone(ambiguous);
 await assert.rejects(replaceClientCertificate(ambiguous,selector,replacement),/ambiguous_certificate_binding/);
 assert.deepEqual(ambiguous,before);
 await assert.rejects(replaceClientCertificate(policy,selector,{...replacement,certificateSha256:"b".repeat(64)}));
});

test("same, revoked or already bound replacement certificates are refused",async()=>{
 const {policy,selector,replacement,otherHash}=await fixture();
 await assert.rejects(replaceClientCertificate(policy,selector,{...replacement,certificateDer:policy.bindings[0].certificateDer,certificateSha256:selector.sha256}));
 await assert.rejects(replaceClientCertificate({...policy,revokedSubjects:[replacement.certificateSha256]},selector,replacement));
 await assert.rejects(replaceClientCertificate({...policy,revokedSubjects:[selector.sha256]},selector,replacement));
 await assert.rejects(replaceClientCertificate(policy,selector,{...replacement,certificateDer:policy.bindings[1].certificateDer,certificateSha256:otherHash}));
 await assert.rejects(replaceClientCertificate(policy,selector,{...replacement,notAfter:"2000-01-01T00:00:00Z"}));
});

test("replacement refuses missing modes and mismatched client network selectors",async()=>{
 const {policy,selector,replacement}=await fixture();
 await assert.rejects(replaceClientCertificate({...policy,certificateModeGrants:[]},selector,replacement));
 const broken=structuredClone(policy);broken.router.clientNetworks[0].certificateSha256="b".repeat(64);
 await assert.rejects(replaceClientCertificate(broken,selector,replacement));
});

test("certificate selection verifies backend response, uploaded DER and SHA-256",async()=>{
 const {replacement}=await fixture();
 const response={...replacement,chainValidated:false,certificateModeGranted:false};
 assert.deepEqual(await inspectReplacementCertificate(response,replacement.certificateDer),replacement);
 for(const changed of [{certificateSha256:"b".repeat(64)},{certificateDer:[]},{chainValidated:true},{notAfter:"invalid"}])
  await assert.rejects(inspectReplacementCertificate({...response,...changed},replacement.certificateDer));
 await assert.rejects(inspectReplacementCertificate(response,[1,2,3]));
});

test("empty, oversized, malformed base64 and non-octet certificates are refused",()=>{
 for(const value of [[],[256],[-1],[1.5],new Array(8193).fill(1),"","AA","!!!!","AAAA=","AB=="])
  assert.throws(()=>certificateBytes(value));
});

test("replacement ADVANCE retains the authority profile/checkpoint and requires explicit review",async()=>{
 const server=await createServer({server:{middlewareMode:true},appType:"custom",logLevel:"silent"});
 try{
  const {buildAdvanceReview}=await server.ssrLoadModule("/src/AuthorityLifecyclePanel.tsx");
  const {policy,selector,replacement}=await fixture();
  const hash=(c:string)=>c.repeat(64);
  const current={authorityId:"authority",organizationId:"fixture",issuerPath:"C:\\issuer",publicKeyPath:"C:\\public",publicKeySha256:hash("b"),trustState:"registered",
   latestPublication:{historyPath:"C:\\history",revision:1,expiresAt:3000,policyAvailable:true,profileSha256:hash("c"),policySha256:hash("d"),policy},
   independentTrust:{trustPath:"C:\\anchor",trustSha256:hash("e"),checkpoint:{revision:1,publicationSha256:hash("f")},publicKeySha256:hash("b"),pinsVerified:true,chainVerified:true,excludedAuthoritySha256:[],requiredRevokedSubjects:[]}};
  const before=structuredClone(current),calls:{path:string;body:unknown}[]=[];
  const request=async(path:string,body:unknown)=>{
   calls.push({path,body});
   if(path==="revocation-review/hash")return {reviewSha256:hash("1"),completenessVerified:false};
   if(path==="hash")return {policySha256:hash("2")};
   if(path==="prepare")return {policySha256:hash("2"),confirmationSha256:hash("3")};
   throw new Error("unexpected mutation");
  };
  const input={current,action:"replace_certificate",target:{...selector,kind:"certificate",label:"selected"},replacement,replacementAccepted:true,minutes:10080,custodian:"custodian",scope:"review",owner:"owner",organizationName:"Fixture",now:1000,request,t:(fr:string)=>fr};
  for(const changed of [{replacementAccepted:false},{target:{...input.target,portId:99}},{target:{...input.target,kind:"directory"}},{replacement:{...replacement,certificateSha256:hash("9")}},{minutes:10081}]){
   await assert.rejects(buildAdvanceReview({...input,...changed}));assert.equal(calls.length,0);
  }
  const review=await buildAdvanceReview(input),publication=review.request.publication;
  assert.deepEqual(calls.map(c=>c.path),["revocation-review/hash","hash","prepare"]);
  assert.equal(publication.approval.operation,"ADVANCE");
  assert.equal(publication.approval.profileSha256,current.latestPublication.profileSha256);
  assert.deepEqual(publication.approval.baseCheckpoint,current.independentTrust.checkpoint);
  assert.equal(publication.issuerPath,current.issuerPath);
  assert.equal(publication.policy.revision,2);
  assert.equal(publication.policy.expiresAt,1000+604800);
  assert.deepEqual(publication.policy.revokedSubjects,policy.revokedSubjects);
  assert.deepEqual(publication.policy.bindings[1],policy.bindings[1]);
  assert.deepEqual(current,before);
  assert.match(review.summary,/perd l’accès de cette liaison/);
  assert.ok(review.summary.includes(selector.sha256)&&review.summary.includes(replacement.certificateSha256));
 }finally{await server.close();}
});
