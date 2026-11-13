// Browser plugin not available in this session. Real Edge and the real Speed8 API.
// No route interception, UI mock, fabricated response or injected engine state.
import assert from 'node:assert/strict';
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const {chromium}=await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
const phase=process.argv[2]??'state';assert(['state','prepare','confirm'].includes(phase));
const evidence=resolve(process.env.KVP_EVIDENCE_DIRECTORY);await mkdir(evidence,{recursive:true});
const browser=await chromium.launch({headless:true,executablePath:process.env.KVP_BROWSER_EXE});
const page=await browser.newPage({viewport:{width:1440,height:1000}});page.setDefaultTimeout(25000);
const errors=[],requests=[];page.on('pageerror',e=>errors.push(e.message));
page.on('console',m=>{if(m.type()==='error'&&!/\b(?:401|403|409|503)\b/.test(m.text()))errors.push(m.text());});
page.on('response',r=>{if(r.url().includes('/api/v1/engine/port-changes'))requests.push({url:new URL(r.url()).pathname,status:r.status()});});
const reason='Recette RC1 Speed8 retrait du droit de donnees';
try{
 await page.goto('http://127.0.0.1:5088/');assert.equal(await page.title(),'Kermaria VPN — Administration');
 await page.getByLabel('Jeton d’accès').fill((await readFile(process.env.KVP_ADMIN_TOKEN_FILE,'utf8')).trim());
 await page.getByRole('button',{name:'Ouvrir la session',exact:true}).click();
 await page.getByText('Organisation : org-lab',{exact:false}).waitFor({timeout:60000});
 await page.getByRole('button',{name:'Ports',exact:true}).click();
 const panel=page.getByRole('region',{name:'Modification des ports — politique effective',exact:true});
 await panel.getByText(/Révision \d+ · SHA-256/).waitFor();
 if(phase==='prepare'){
  const row=panel.getByRole('row').filter({has:page.getByRole('cell',{name:'801',exact:true})});
  await row.getByRole('button',{name:'Choisir',exact:true}).click();
  await panel.getByRole('combobox').selectOption('revoke_certificate');
  await panel.getByLabel('Motif obligatoire',{exact:true}).fill(reason);
  await panel.getByRole('button',{name:'Enregistrer l’intention',exact:true}).click();
  await panel.getByText(/Intention enregistrée, en attente/).waitFor();
  const downloadEvent=page.waitForEvent('download');
  await panel.getByRole('button',{name:'Télécharger l’intention publique',exact:true}).click();
  const download=await downloadEvent;await download.saveAs(resolve(evidence,'revoke-intent.json'));
  const intent=JSON.parse(await readFile(resolve(evidence,'revoke-intent.json'),'utf8'));
  assert.equal(intent.organization,'org-lab');assert.equal(intent.hubId,'speed8-l3');assert.equal(intent.portId,801);assert.equal(intent.change.operation,'revoke_certificate');
  const base=await page.request.get('http://127.0.0.1:5088/api/v1/engine/port-changes/base');assert.equal(base.status(),200);
  await writeFile(resolve(evidence,'base-policy.json'),JSON.stringify(await base.json(),null,2));
 }
 if(phase==='confirm'){
  const intent=JSON.parse(await readFile(resolve(evidence,'revoke-intent.json'),'utf8'));
  await panel.getByLabel('Clé d’idempotence',{exact:true}).fill(intent.idempotencyKey);
  await panel.getByLabel('Motif initial',{exact:true}).fill(reason);
  await panel.getByRole('button',{name:'Rechercher',exact:true}).click();
  await panel.getByRole('button',{name:'Télécharger l’intention publique',exact:true}).waitFor();
  await panel.getByRole('checkbox').check();
  await panel.getByRole('button',{name:'Vérifier la politique appliquée',exact:true}).click();
  await panel.getByText(/Application confirmée par le moteur : révision/).waitFor({timeout:60000});
  assert(!await panel.getByRole('alert').count());
 }
 const body=await page.locator('body').innerText();assert(!/vite-error-overlay|Internal Server Error/.test(body));assert.equal(errors.length,0,errors.join('\n'));
 const engineReply=await page.request.get('http://127.0.0.1:5088/api/v1/engine/status');assert.equal(engineReply.status(),200);
 const engine=await engineReply.json();assert.equal(engine.organization,'org-lab');assert(!engine.sessions.some(s=>s.transport==='local_wintun'));
 await page.screenshot({path:resolve(evidence,`web-${phase}.png`)});
 await panel.screenshot({path:resolve(evidence,`web-${phase}-ports.png`)});
 const result={mode:'LAB_ONLY',source:'native_browser_real_speed8_api',phase,utc:new Date().toISOString(),url:page.url(),title:await page.title(),viewport:page.viewportSize(),errors,requests,displayed:await panel.innerText(),engine};
 await writeFile(resolve(evidence,`web-${phase}.json`),JSON.stringify(result,null,2));
 console.log(JSON.stringify({phase,errors,requests,sessions:engine.sessions.length}));
}catch(e){await page.screenshot({path:resolve(evidence,`web-${phase}-failure.png`)}).catch(()=>{});console.error((await page.locator('body').innerText()).slice(-4500));throw e;}
finally{await browser.close();}
