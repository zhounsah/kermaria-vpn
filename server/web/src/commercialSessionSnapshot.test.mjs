import {test} from "node:test";
import assert from "node:assert/strict";
import {parseHubSnapshot} from "./commercialSessionSnapshot.ts";

const hash="a".repeat(64);const base={hubId:"hub",portId:1,generation:"b".repeat(32),certificateThumbprint:hash,certificate_sha256:hash,directory_subject_id:null};
const parse=(session)=>parseHubSnapshot({available:true,source:"engine",revision:"1",sessions:[session]},"hub");
test("KVP5 admitted certificate L2 and L3 and legacy certificate connected are accepted",()=>{
 for(const layer of ["L2","L3"])assert.ok(parse({...base,identity_type:"certificate",state:"admitted",layer}));
 assert.ok(parse({...base,identity_type:"certificate",state:"connected",layer:null}));
 assert.ok(parse({...base,identity_type:null,state:"connected",layer:null,certificate_sha256:null}));
});
test("certificate claims with invalid state, layer, SID or hash fail closed",()=>{
 for(const patch of [{identity_type:"certificate",state:"admitted",layer:null},{identity_type:null,state:"admitted",layer:"L2"},{identity_type:"certificate",state:"connected",layer:"L2"},{identity_type:"certificate",state:"admitted",layer:"L2",directory_subject_id:"S-1-5-21-1"},{identity_type:"certificate",state:"admitted",layer:"L2",certificate_sha256:"c".repeat(64)},{identity_type:"certificate",state:"admitted",layer:"L3",certificateThumbprint:null}])assert.equal(parse({...base,...patch}),null);
});
test("password admission requires a canonical AD or local subject and no certificate",()=>{
 const directory={...base,identity_type:"directory",state:"admitted",layer:"L3",certificateThumbprint:null,certificate_sha256:null,directory_subject_id:"S-1-5-21-1"};assert.ok(parse(directory));assert.equal(parse({...directory,certificateThumbprint:hash}),null);assert.equal(parse({...directory,state:"connected"}),null);
 assert.ok(parse({...directory,directory_subject_id:"local:"+"a".repeat(32)}));
 assert.equal(parse({...directory,directory_subject_id:"local:"+"0".repeat(32)}),null);
 assert.equal(parse({...directory,directory_subject_id:"local:"+"A".repeat(32)}),null);
});
test("a signed-certificate session names only an admitted local account with the observed certificate",()=>{
 const named={...base,identity_type:"certificate",state:"admitted",layer:"L2",local_account_id:"local:"+"d".repeat(32)};
 assert.equal(parse(named)?.sessions[0].local_account_id,named.local_account_id);
 for(const patch of [{local_account_id:"S-1-5-21-1"},{local_account_id:"local:"+"0".repeat(32)},
    {certificate_sha256:null},{state:"connected",layer:null},{identity_type:"directory",certificate_sha256:null,
      certificateThumbprint:null,directory_subject_id:"S-1-5-21-1"}])
    assert.equal(parse({...named,...patch}),null);
});
