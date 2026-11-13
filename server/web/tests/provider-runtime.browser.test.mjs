// LAB_ONLY : vrai React/Chromium, API et moteur intégralement doublés.
// Browser plugin not available ; Playwright déjà installé, sans ajout de dépendance.
import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

test("Diagnostics : HOLD historique, Quarantine, 503, expiration et ACL", {skip:!process.env.KVP_PLAYWRIGHT_MODULE,timeout:45000}, async t => {
  const {chromium}=await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
  const vite=await createServer({server:{host:"127.0.0.1",port:0},logLevel:"silent"});await vite.listen();
  let browser;t.after(async()=>{try{await browser?.close();}finally{await vite.close();}});
  browser=await chromium.launch({headless:true,...(process.env.KVP_BROWSER_EXE?{executablePath:process.env.KVP_BROWSER_EXE}:{})});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});page.setDefaultTimeout(6000);
  let mode="held",role="admin",reads=0,delay=0;
  const errors=[];page.on("pageerror",e=>errors.push(e.message));
  page.on("console",msg=>{if(msg.type()==="error"&&!/\b(?:401|403|503)\b/.test(msg.text()))errors.push(msg.text());});
  await page.route("**/api/v1/**",async route=>{
    const path=new URL(route.request().url()).pathname;let status=200,body;
    switch(path){
      case "/api/v1/admin-session":body={mode:"LAB_ONLY",csrf:"a".repeat(43),expiresAt:"2099-01-01T00:00:00Z"};break;
      case "/api/v1/health":body={mode:"LAB_ONLY",engineState:"unavailable"};break;
      case "/api/v1/hubs":body={organization:"org-lab",hubs:[]};break;
      case "/api/v1/audit":body={entries:[]};break;
      case "/api/v1/capabilities":body={mode:"LAB_ONLY",organization:"org-lab",role,permissions:role==="admin"?["engine.provider.runtime.read"]:[],engineReadConfigured:true,engineControlConfigured:true};break;
      case "/api/v1/engine/provider-runtime":{
        reads++;const now=Math.floor(Date.now()/1000);
        body={version:1,mode:"LAB_ONLY",organization:mode==="cross-org"?"org-other":"org-lab",source:"engine",scope:"provider_held_lifecycle",activation:"unavailable",fallback:false,capturedAt:now,
          runs:[{providerId:"openvpn-lab",hubId:"hub-a",portId:1,generation:"a".repeat(32),policyRevision:3,policySha256:"b".repeat(64),correlationId:"c".repeat(32),phase:mode==="quarantine"?"quarantine":mode==="connected"?"connected":"held",observedAt:now-60,stopReason:mode==="quarantine"?"cleanup_unconfirmed":null,backendPid:mode==="quarantine"?null:123,activation:"unavailable"}]};
        if(mode==="503"){status=503;body={};}if(mode==="empty")body.runs=[];
        if(delay)await new Promise(resolve=>setTimeout(resolve,delay));break;
      }
      default:status=503;body={};
    }
    await route.fulfill({status,contentType:"application/json",headers:{"Cache-Control":"no-store"},body:JSON.stringify(body)});
  });
  const url=`http://127.0.0.1:${vite.httpServer.address().port}/`;
  await page.goto(url);assert.equal(page.url(),url);assert.match(await page.title(),/Kermaria/);
  await page.getByRole("button",{name:"Diagnostics",exact:true}).click();
  const panel=page.getByRole("region",{name:"Supervision du cycle provider",exact:true});
  await panel.getByText("HOLD (held)",{exact:true}).waitFor();
  await panel.getByText("Identifiants exacts").click();await panel.getByText("a".repeat(32),{exact:true}).waitFor();
  assert.doesNotMatch(await panel.innerText(),/connecté|connected/i);
  assert.equal(await panel.getByRole("button",{name:/Arrêter/}).count(),0);
  mode="quarantine";await panel.getByRole("button",{name:"Relire le cycle"}).click();
  await panel.getByText("Quarantine (quarantine)",{exact:true}).waitFor();await panel.getByText("cleanup_unconfirmed",{exact:true}).waitFor();
  await panel.scrollIntoViewIfNeeded();
  if(process.env.KVP_RUNTIME_SCREENSHOT)await page.screenshot({path:process.env.KVP_RUNTIME_SCREENSHOT+"-desktop.png"});
  await page.setViewportSize({width:390,height:844});await panel.scrollIntoViewIfNeeded();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true);
  if(process.env.KVP_RUNTIME_SCREENSHOT)await page.screenshot({path:process.env.KVP_RUNTIME_SCREENSHOT+"-mobile.png"});
  await page.setViewportSize({width:1440,height:1000});
  mode="503";delay=300;await panel.getByRole("button",{name:"Relire le cycle"}).click();
  await panel.getByText(/Lecture en cours/).waitFor();assert.equal(await panel.getByText("Quarantine (quarantine)",{exact:true}).count(),0);
  await panel.getByText("Supervision indisponible (503).",{exact:true}).waitFor();delay=0;
  for(const invalid of ["connected","cross-org"]){mode=invalid;await panel.getByRole("button",{name:"Relire le cycle"}).click();await panel.getByText(/réponse non vérifiable/).waitFor();assert.equal(await panel.locator("tbody tr").count(),0);}
  mode="empty";await panel.getByRole("button",{name:"Relire le cycle"}).click();await panel.getByText(/Aucune tentative de cycle/).waitFor();
  mode="held";await panel.getByRole("button",{name:"Relire le cycle"}).click();await panel.getByText("HOLD (held)",{exact:true}).waitFor();
  await panel.getByText(/Capture expirée/).waitFor();assert.equal(await panel.locator("tbody tr").count(),0);
  role="auditor";const before=reads;await page.getByRole("button",{name:/Actualiser/}).first().click();
  await panel.getByText("Lecture non autorisée pour ce rôle.",{exact:true}).waitFor();assert.equal(reads,before);
  assert.equal(await panel.getByRole("button",{name:"Relire le cycle"}).isDisabled(),true);
  assert.equal(await page.locator("vite-error-overlay").count(),0);assert.deepEqual(errors,[]);
});
