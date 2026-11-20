import {test} from "node:test";
import assert from "node:assert/strict";
import {compileInitialGrants} from "./initialPolicyGrants.ts";

const a={id:"a",name:"Alice",hubId:"hub",port:101,vlan:10,mac:"02:00:00:00:00:01",modes:["l2"],neighborIp:"",identity:{kind:"directory",sid:"S-1-5-21-101"}};
const b={id:"b",name:"Bob",hubId:"hub",port:102,vlan:10,mac:"02:00:00:00:00:02",modes:["l2"],neighborIp:"",identity:{kind:"certificate",der:[1,2,3],sha256:"a".repeat(64)}};
const router={id:"router-id",port:500,hubId:"hub",vlan:10,address:"10.1.0.1",network:"10.1.0.0",prefix:24,mac:"02:00:00:00:00:aa",mtu:1500};
test("multiple AD and certificate grants compile together with no implicit rules",()=>{const result=compileInitialGrants("org",[a,b],[],null);assert.equal(result.subjectBindings.length,1);assert.equal(result.bindings.length,1);assert.equal(result.certificateModeGrants.length,1);assert.equal(result.subjectBindings[0].portId,101);assert.equal(result.bindings[0].portId,102);assert.deepEqual(result.rules,[]);assert.equal(result.router,null);});
test("a local password subject generates a signed binding with the exact hub and mode",()=>{
 const sid="local:"+"a".repeat(32);
 const grant={...a,identity:{kind:"directory",sid}};
 const [binding]=compileInitialGrants("org",[grant],[],null).subjectBindings;
 assert.equal(binding.subjectSid,sid);
 assert.equal(binding.hubId,"hub");
 assert.deepEqual(binding.allowedModes,["l2"]);
 assert.throws(()=>compileInitialGrants("org",[{...grant,identity:{kind:"directory",sid:"local:"+"0".repeat(32)}}],[],null),/invalid_identity/);
});
test("rules select exact draft ports, preserving direction and stable ports",()=>{const result=compileInitialGrants("org",[a,b],[{from:"a",to:"b"}],null);assert.deepEqual(result.rules,[{organizationId:"org",hubId:"hub",fromPort:101,toPort:102}]);assert.throws(()=>compileInitialGrants("org",[a,b],[{from:"b",to:"absent"}],null));});
test("multiple L3 grants require explicit reciprocal rules and include both neighbors",()=>{const x={...a,modes:["l3"],neighborIp:"10.1.0.2"},y={...b,modes:["l2","l3"],neighborIp:"10.1.0.3"};const rules=[{from:"a",to:"router"},{from:"router",to:"a"},{from:"b",to:"router"},{from:"router",to:"b"}];assert.throws(()=>compileInitialGrants("org",[x,y],rules.slice(0,2),router),/missing_l3_explicit_rules/);const result=compileInitialGrants("org",[x,y],rules,router);assert.deepEqual(result.router.interfaces[0].neighbors.map(n=>n.address),["10.1.0.2","10.1.0.3"]);assert.equal(result.rules.length,4);});
test("reject unsupported multi-hub L3, absent neighbor, duplicate ports and MAC",()=>{const x={...a,modes:["l3"],neighborIp:"10.1.0.2"},y={...b,modes:["l3"],neighborIp:"10.1.0.3",hubId:"other"};assert.throws(()=>compileInitialGrants("org",[x,y],[{from:"a",to:"router"},{from:"router",to:"a"}],router),/unsupported_multihub_router/);assert.throws(()=>compileInitialGrants("org",[{...x,neighborIp:""}],[],router),/missing_l3_neighbor/);assert.throws(()=>compileInitialGrants("org",[a,{...b,port:a.port}],[],null),/invalid_grant/);assert.throws(()=>compileInitialGrants("org",[a,{...b,mac:a.mac}],[],null),/duplicate_identity_or_mac/);});
