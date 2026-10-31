// LAB_ONLY : deux étapes, redémarrer le moteur entre create et delete.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE);
const fs = require('node:fs');
(async () => {
  const browser = await chromium.launch({ executablePath: process.env.KVPN_BROWSER_EXECUTABLE, headless: true });
  const page = await browser.newPage({viewport:{width:1280,height:800}});
  const errors=[]; page.on('pageerror',e=>errors.push(e.message)); page.on('console',m=>{if(m.type()==='error')errors.push(m.text())});
  await page.route('**/favicon.ico',r=>r.fulfill({status:204}));
  await page.goto('http://127.0.0.1:5179/', {waitUntil:'networkidle'});
  await page.getByLabel('Jeton d’accès').fill(process.env.KVPN_TEST_ADMIN_TOKEN);
  await page.getByRole('button',{name:'Ouvrir la session'}).click();
  const id='hub-web-p6'; const headers={Authorization:'Bearer '+process.env.KVPN_TEST_ADMIN_TOKEN,'X-Action-Reason':'validation laboratoire'};
  if(process.env.KVPN_PHASE==='create') {
    await page.getByRole('button',{name:'Créer un hub moteur vide'}).click();
    const modal=page.getByRole('dialog'); await modal.getByLabel('Identifiant').fill(id); await modal.getByLabel('Nom',{exact:true}).fill('Hub phase 6'); await modal.getByLabel('Motif de l’action').fill('validation laboratoire');
    const response=page.waitForResponse(r=>r.url().endsWith('/api/v1/engine/hubs')&&r.request().method()==='POST');
    await modal.getByRole('button',{name:'Créer',exact:true}).click(); const created=await response;
    if(created.status()!==201)throw Error('création '+created.status());
    await page.getByText(id,{exact:true}).waitFor();
    fs.writeFileSync(process.env.KVPN_EVIDENCE_JSON,JSON.stringify({mode:'LAB_ONLY',web_create:created.status()},null,2));
  } else {
    await page.getByText(id,{exact:true}).waitFor();
    await page.getByRole('button',{name:'Supprimer un hub administratif vide'}).click();
    const modal=page.getByRole('dialog'); await modal.getByLabel('Identifiant').fill(id); await modal.getByLabel('Motif de l’action').fill('validation laboratoire');
    const request=page.waitForRequest(r=>r.url().endsWith('/api/v1/engine/hubs/delete')&&r.method()==='POST');
    const response=page.waitForResponse(r=>r.url().endsWith('/api/v1/engine/hubs/delete')&&r.request().method()==='POST');
    await modal.getByRole('button',{name:'Supprimer',exact:true}).click(); const sent=await request, deleted=await response;
    if(deleted.status()!==200)throw Error('suppression '+deleted.status());
    await page.getByText('Suppression confirmée ou demande reprise par le moteur.').waitFor();
    const key=sent.headers()['idempotency-key'];
    const retry=await page.request.post('http://127.0.0.1:5088/api/v1/engine/hubs/delete',{headers:{...headers,'Idempotency-Key':key},data:{id,name:id}});
    const conflict=await page.request.post('http://127.0.0.1:5088/api/v1/engine/hubs/delete',{headers:{...headers,'Idempotency-Key':key},data:{id,name:'changed'}});
    const signed=await page.request.post('http://127.0.0.1:5088/api/v1/engine/hubs/delete',{headers:{...headers,'Idempotency-Key':'129a568f-bec0-4924-badd-94c5fa0b8caa'},data:{id:'l2',name:'l2'}});
    const denied=await page.request.post('http://127.0.0.1:5088/api/v1/engine/hubs/delete',{headers:{Authorization:'Bearer '+process.env.KVPN_TEST_AUDITOR_TOKEN,'X-Action-Reason':'validation laboratoire','Idempotency-Key':'229a568f-bec0-4924-badd-94c5fa0b8caa'},data:{id:'l2',name:'l2'}});
    const snapshot=await (await page.request.get('http://127.0.0.1:15910/internal/v1/status?organization=org-lab',{headers:{Authorization:'Bearer '+process.env.KVPN_TEST_READ_TOKEN}})).json();
    if(retry.status()!==200||conflict.status()!==409||signed.status()!==409||denied.status()!==403||snapshot.hubs.some(h=>h.id===id)||!snapshot.hubs.some(h=>h.id==='l2'&&h.ports.length===2)) throw Error('validation de suppression échouée');
    await page.getByLabel('Langue').selectOption('en'); await page.getByRole('button',{name:'Delete an empty administrative hub'}).waitFor();
    await page.screenshot({path:process.env.KVPN_EVIDENCE_SCREENSHOT});
    const previous=JSON.parse(fs.readFileSync(process.env.KVPN_EVIDENCE_JSON));
    fs.writeFileSync(process.env.KVPN_EVIDENCE_JSON,JSON.stringify({...previous,after_restart_hub_present:true,web_delete:deleted.status(),replay:retry.status(),modified_replay:conflict.status(),signed_nonempty_denied:signed.status(),auditor_denied:denied.status(),engine_hub_absent:true,signed_hub_ports:2,browser_errors:errors.length},null,2));
  }
  if(errors.length)throw Error(errors.join('; ')); await browser.close();
})().catch(e=>{console.error(e);process.exit(1)});
