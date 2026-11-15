// Actual browser + actual loopback API. Explicit independent owner/test objects
// only; no VPN, system service, PKI provider or production environment involved.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir,writeFile,readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer } from 'vite';
import { createServer as createPortProbe } from 'node:net';

test('commercial fresh install remains empty until an administrator explicitly configures it',{timeout:60000},async t=>{
 assert.ok(process.env.KVP_PLAYWRIGHT_MODULE&&process.env.KVP_NEUTRAL_API_DLL&&process.env.KVP_NEUTRAL_TEST_INIT_DLL&&process.env.KVP_NEUTRAL_EVIDENCE);
 const {chromium}=await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
 const out=resolve(process.env.KVP_NEUTRAL_EVIDENCE);await mkdir(out,{recursive:true});
 const data=resolve(out,randomBytes(8).toString('hex'));
 await new Promise((accept,reject)=>{const setup=spawn('dotnet',[process.env.KVP_NEUTRAL_TEST_INIT_DLL,'--initialize-browser-fixture',data],{windowsHide:true,stdio:'ignore',env:{...process.env,DOTNET_GENERATE_ASPNET_CERTIFICATE:'false'}});setup.once('exit',code=>code===0?accept():reject(new Error(`Independent browser credential fixture failed ${code}`)));});
 const tokenFile=resolve(data,'browser-fixture.token'),credential=await readFile(tokenFile,'utf8');
 const probe=createPortProbe();await new Promise(resolve=>probe.listen(0,'127.0.0.1',resolve));const frontendPort=probe.address().port;await new Promise(resolve=>probe.close(resolve));
 const frontendOrigin=`http://127.0.0.1:${frontendPort}`;
 const backend=spawn('dotnet',[process.env.KVP_NEUTRAL_API_DLL,'--data-dir',data,'--management-url','http://127.0.0.1:0','--console-origin',frontendOrigin,'--admin-token-file',tokenFile,'--administrator-id','fixture-administrator'],{windowsHide:true,env:{...process.env,DOTNET_GENERATE_ASPNET_CERTIFICATE:'false',DOTNET_CLI_TELEMETRY_OPTOUT:'1'},stdio:['ignore','pipe','pipe']});
 let browser,vite;
 t.after(async()=>{try{await browser?.close();await vite?.close();}finally{backend.kill();}});
 const endpoint=await new Promise((accept,reject)=>{let buffer='';const timeout=setTimeout(()=>reject(new Error('API startup deadline')),20000);backend.stdout.on('data',chunk=>{buffer+=chunk;const m=buffer.match(/Now listening on: (http:\/\/127\.0\.0\.1:\d+)/);if(m){clearTimeout(timeout);accept(m[1]);}});backend.once('exit',code=>{clearTimeout(timeout);reject(new Error(`API early exit ${code}`));});});
 vite=await createServer({server:{host:'127.0.0.1',port:frontendPort,strictPort:true,proxy:{'/api':endpoint}},logLevel:'silent'});await vite.listen();
 browser=await chromium.launch({headless:true,executablePath:process.env.KVP_BROWSER_EXE});
 const page=await browser.newPage({viewport:{width:1440,height:1000}});const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/`);
 assert.equal(await page.title(),'Kermaria VPN');await page.getByRole('heading',{name:'Installation vierge',exact:true}).waitFor();
 assert.equal(await page.locator('.topbar').innerText(),'Kermaria VPN');
 await page.screenshot({path:resolve(out,'empty-desktop.png')});
 await page.getByLabel('Identifiant d’accès administrateur').fill(credential);
 await page.getByRole('button',{name:'Charger la configuration',exact:true}).click();
 await page.getByRole('heading',{name:'Configuration — révision 0',exact:true}).waitFor();
 const editor=page.getByRole('textbox',{name:'Configuration administrateur',exact:true});const config=JSON.parse(await editor.inputValue());
 for(const name of ['organizations','hubs','addressPools','routes','acl','transports','modules','pkiProviders','trustAnchors'])assert.deepEqual(config[name],[],name);
 config.organizations=[{id:'independent-fixture',name:'Owner-created fixture'}];
 await editor.fill(JSON.stringify(config));await page.getByLabel('Motif du changement').fill('Explicit independent browser fixture');
 const put=page.waitForResponse(r=>r.url().endsWith('/api/v1/configuration')&&r.request().method()==='PUT');
 await page.getByRole('button',{name:'Enregistrer une nouvelle révision',exact:true}).click();
 const saved=await put;assert.equal(saved.status(),200,await saved.text());
 await page.getByRole('heading',{name:'Configuration — révision 1',exact:true}).waitFor();
 await page.getByRole('heading',{name:'Configuration administrateur présente',exact:true}).waitFor();
 assert.equal(await page.locator('vite-error-overlay').count(),0);assert.deepEqual(errors,[]);
 await page.screenshot({path:resolve(out,'configured-desktop.png')});await page.setViewportSize({width:390,height:844});await page.screenshot({path:resolve(out,'configured-mobile.png')});
 await writeFile(resolve(out,'result.json'),JSON.stringify({scope:'real_react_browser_real_loopback_api_independent_fixtures_only',browserFallback:'Browser plugin not available; existing Playwright/Edge',administratorCredential:'independent_current_user_fixture_not_machine_provisioning',emptyInstallVerified:true,ownerExplicitRevision:1,dataAdmission:'denied_until_independently_authorized_policy',errors,nativeVpnQualified:false},null,2));
});
