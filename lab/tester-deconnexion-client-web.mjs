// LAB_ONLY : client HTTP de la console, API .NET et moteur QUIC réels sur loopback.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
const nativeFetch = globalThis.fetch;
globalThis.fetch = (url, options) => nativeFetch(new URL(url, 'http://127.0.0.1:5088'), options);
const {sessionTargets, disconnectSession, loadDashboard} = await import('../server/web/src/api.ts');
const admin=process.env.KVPN_TEST_ADMIN_TOKEN, auditor=process.env.KVPN_TEST_AUDITOR_TOKEN;
const fixture=process.env.KVPN_TEST_WSL_FIXTURE, binary=process.env.KVPN_TEST_WSL_BINARY;
if (!admin || !auditor || !fixture || !binary) throw new Error('Variables de laboratoire manquantes');
const key=randomUUID(), stale=randomUUID();
let probe;
try {
  await assert.rejects(sessionTargets(auditor, 'org-lab'), /forbidden/);
  const target = (await sessionTargets(admin, 'org-lab')).find(s => s.hubId==='l2' && s.portId===1);
  assert.ok(target);
  await assert.rejects(disconnectSession(auditor, target, 'validation laboratoire', stale),/forbidden/);
  await disconnectSession(admin, target, 'validation laboratoire', key);
  probe=spawn('wsl.exe',['-e',`${binary}/kvp-probe-lab`,'127.0.0.1:44555','localhost',`${fixture}/ca.der`,`${fixture}/client-a.der`,`${fixture}/client-a-key.der`,'org-lab','l2'],{stdio:['pipe','pipe','pipe']});
  const connected=await new Promise((resolve,reject)=>{let output='';let timer=setTimeout(()=>reject(new Error('reconnexion timeout')),10000);probe.stdout.on('data',d=>{output+=d; if(output.includes('LAB_ONLY CONNECTED')){clearTimeout(timer);resolve(true)}});probe.on('exit',c=>reject(new Error('reconnexion sortie '+c)));});
  assert.ok(connected);
  await disconnectSession(admin,target,'validation laboratoire',key);
  await assert.rejects(disconnectSession(admin,target,'validation laboratoire',stale),/conflict/);
  const snapshot=(await loadDashboard(admin)).engine;
  assert.ok(snapshot.sessions.some(s=>s.hubId==='l2'&&s.portId===1));
  console.log(JSON.stringify({mode:'LAB_ONLY',web_client_api_engine:'ok',admin_disconnect:200,replay:200,stale_generation:409,auditor_targets:403,auditor_disconnect:403,reconnected_session_alive:true}));
} finally { if(probe) probe.kill(); }
