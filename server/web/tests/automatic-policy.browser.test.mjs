// LAB_ONLY : navigateur local et API entièrement simulée.
import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

test("politique automatique : configuration, refus, désactivation et droits", {skip:!process.env.KVP_PLAYWRIGHT_MODULE, timeout:45000}, async t => {
  const {chromium}=await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
  const vite=await createServer({server:{host:"127.0.0.1",port:0},logLevel:"silent"}); await vite.listen();
  let browser; t.after(async()=>{try{await browser?.close();}finally{await vite.close();}});
  browser=await chromium.launch({headless:true,...(process.env.KVP_BROWSER_EXE?{executablePath:process.env.KVP_BROWSER_EXE}:{})});
  const page=await browser.newPage({viewport:{width:1440,height:1000}}); page.setDefaultTimeout(6000);
  let policy=null, responseStatus=409, enrollmentAvailable=true, policyMissing=false, role="admin";
  const posts=[], errors=[];
  page.on("pageerror",error=>errors.push(error.message));
  page.on("console",message=>{if(message.type()==="error"&&!/\b(?:403|409|503)\b/.test(message.text())) errors.push(message.text());});
  await page.route("**/api/v1/**",async route=>{
    const req=route.request(), path=new URL(req.url()).pathname; let status=200, body;
    switch(path){
      case "/api/v1/admin-session": body={mode:"LAB_ONLY",csrf:"a".repeat(43),expiresAt:"2099-01-01T00:00:00Z"}; break;
      case "/api/v1/health": body={mode:"LAB_ONLY",engineState:"unavailable"}; break;
      case "/api/v1/hubs": body={organization:"org-lab",hubs:[]}; break;
      case "/api/v1/audit": body={entries:[]}; break;
      case "/api/v1/capabilities": body={mode:"LAB_ONLY",organization:"org-lab",role,permissions:[],engineReadConfigured:false,engineControlConfigured:false}; break;
      case "/api/v1/enrollments":
        if(!enrollmentAvailable){status=503;body={};break;}
        body={mode:"LAB_ONLY",organization:"org-lab",engineState:"unavailable",enrollments:[{clientId:"client-a",hubId:"hub-a",portId:1,lastConfirmedState:"applied",revision:1,updatedAt:"2026-11-07T00:00:00Z",portSession:"unavailable",clientSession:"unavailable"}]}; break;
      case "/api/v1/updates/status":
        body={catalogRevision:5,catalogStatus:"stored",packages:[{version:"0.1.2",sha256:"b".repeat(64),status:"quarantined",authenticodeApproval:"recorded_historical",publication:"recorded_historical"}],rollouts:[],clientResults:{status:"unavailable"},...(policyMissing?{}:{automaticPolicy:policy})}; break;
      case "/api/v1/updates/results": body={mode:"LAB_ONLY",organization:"org-lab",results:[]}; break;
      case "/api/v1/updates/inventory": body={mode:"LAB_ONLY",organization:"org-lab",reports:[]}; break;
      case "/api/v1/updates/automatic-policy":
        posts.push({headers:req.headers(),body:req.postDataJSON()}); status=responseStatus;
        if(status===201){policy=req.postDataJSON();body={mode:"LAB_ONLY",status:"stored",enabled:policy.enabled};}else body={}; break;
      default:status=503;body={};
    }
    await route.fulfill({status,contentType:"application/json",headers:{"Cache-Control":"no-store"},body:JSON.stringify(body)});
  });
  const url=`http://127.0.0.1:${vite.httpServer.address().port}/`;
  await page.goto(url); assert.equal(page.url(),url); assert.match(await page.title(),/Kermaria/);
  await page.getByRole("button",{name:"Mises à jour",exact:true}).click();
  const panel=page.getByRole("region",{name:"Mise à jour automatique"});
  await panel.getByText("Aucune politique enregistrée.").waitFor();
  await panel.getByLabel("Version automatique").selectOption("0.1.2");
  await panel.getByLabel(/client-a/).check();
  const date=new Date(Date.now()+3600000), local=new Date(date.getTime()-date.getTimezoneOffset()*60000).toISOString().slice(0,16);
  await panel.getByLabel("Expiration de la politique").fill(local);
  await panel.getByLabel("Motif de la politique automatique").fill("essai local");
  await panel.getByRole("button",{name:"Enregistrer la politique automatique"}).click();
  await panel.getByText(/Politique refusée ou conflit/).waitFor(); assert.equal(posts.length,1);
  responseStatus=403;
  await panel.getByRole("button",{name:"Enregistrer la politique automatique"}).click();
  await panel.getByText(/Accès refusé/).waitFor();
  responseStatus=503;
  await panel.getByRole("button",{name:"Enregistrer la politique automatique"}).click();
  await panel.getByText(/Service ou autorité indisponible/).waitFor();
  responseStatus=201;
  await panel.getByRole("button",{name:"Enregistrer la politique automatique"}).click();
  await panel.getByText(/Politique activée enregistrée/).waitFor();
  assert.equal(posts[0].headers["idempotency-key"],posts[3].headers["idempotency-key"]);
  assert.equal(posts[3].headers["x-kvpn-csrf"],"a".repeat(43));
  assert.deepEqual(posts[3].body.clients,["client-a"]);assert.equal(posts[3].body.catalogRevision,5);
  assert.match(await panel.innerText(),/ne prouve aucune remise ni installation/);
  await panel.scrollIntoViewIfNeeded();
  if(process.env.KVP_AUTO_SCREENSHOT) await page.screenshot({path:process.env.KVP_AUTO_SCREENSHOT+"-desktop.png"});
  await page.setViewportSize({width:390,height:844}); await panel.scrollIntoViewIfNeeded();
  assert.equal(await panel.evaluate(e=>e.scrollWidth<=e.clientWidth),true);
  if(process.env.KVP_AUTO_SCREENSHOT) await page.screenshot({path:process.env.KVP_AUTO_SCREENSHOT+"-mobile.png"});
  await page.setViewportSize({width:1440,height:1000});
  await panel.getByRole("button",{name:"Désactiver la politique automatique"}).click();
  await panel.getByText("Politique désactivée enregistrée.").waitFor();assert.equal(posts[4].body.enabled,false);
  enrollmentAvailable=false;
  await page.getByRole("button",{name:"Actualiser",exact:true}).last().click();
  await panel.getByText(/configuration suspendue/).first().waitFor();
  assert.equal(await panel.getByRole("button",{name:"Enregistrer la politique automatique"}).isDisabled(),true);
  policyMissing=true; await page.getByRole("button",{name:"Actualiser",exact:true}).last().click();
  await panel.getByText("État de la politique indisponible.").waitFor();
  assert.equal(await panel.getByRole("button",{name:"Désactiver la politique automatique"}).isDisabled(),true);
  role="auditor"; policyMissing=false; enrollmentAvailable=true;
  await page.reload();
  await page.getByRole("button",{name:"Mises à jour",exact:true}).click();
  await panel.getByText("Politique désactivée enregistrée.").waitFor();
  assert.equal(await panel.getByRole("button",{name:"Enregistrer la politique automatique"}).isDisabled(),true);
  assert.equal(await page.locator("vite-error-overlay").count(),0); assert.deepEqual(errors,[]);
});
