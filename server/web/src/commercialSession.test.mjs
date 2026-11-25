import {test} from "node:test";
import assert from "node:assert/strict";
import {parseCommercialSession} from "./commercialSession.ts";

test("session selects HA only from the authenticated mode advertisement",()=>{
 const session={authenticated:true,administratorId:"owner",role:"admin",authenticationMode:"password"};
 for(const mode of ["configuration-history","windows-engine","unavailable"])
  assert.equal(parseCommercialSession({...session,haAdministrationMode:mode},"password").haAdministrationMode,mode);
 assert.equal(parseCommercialSession({...session,haAdministrationMode:"future-mode"},"password").haAdministrationMode,"unavailable");
 assert.equal(parseCommercialSession(session,"password").haAdministrationMode,undefined);
});

test("authenticated password and legacy sessions return the server actor",()=>{
 for(const authenticationMode of ["password","legacy_token"]){const session={authenticated:true,administratorId:"server.owner-1",role:"admin",authenticationMode};assert.deepEqual(parseCommercialSession(session,authenticationMode),session);}
});
test("unverified, malformed or mismatched session cannot provide an actor",()=>{
 const good={authenticated:true,administratorId:"owner",role:"admin",authenticationMode:"legacy_token"};
 for(const value of [{...good,authenticated:false},{...good,administratorId:""},{...good,administratorId:"owner\nother"},{...good,role:"auditor"},null])assert.throws(()=>parseCommercialSession(value,"legacy_token"));
 assert.throws(()=>parseCommercialSession(good,"password"));
});

test("VIP advertisement requires an explicit boolean",()=>{
 const session={authenticated:true,administratorId:"owner",role:"admin",authenticationMode:"password",haAdministrationMode:"configuration-history"};
 for(const value of [true,false]) assert.equal(parseCommercialSession({...session,ingressVipAdministrationEnabled:value},"password").ingressVipAdministrationEnabled,value);
 for(const value of ["true",1,null]) assert.equal(parseCommercialSession({...session,ingressVipAdministrationEnabled:value},"password").ingressVipAdministrationEnabled,undefined);
});

test("engine maintenance capability is explicitly boolean and absent otherwise",()=>{
 const session={authenticated:true,administratorId:"owner",role:"admin",authenticationMode:"password"};
 for(const value of [true,false]) assert.equal(parseCommercialSession({...session,engineAdmissionMaintenanceEnabled:value},"password").engineAdmissionMaintenanceEnabled,value);
 for(const value of ["true",1,null,{},undefined]) assert.equal(parseCommercialSession({...session,engineAdmissionMaintenanceEnabled:value},"password").engineAdmissionMaintenanceEnabled,undefined);
 assert.equal(parseCommercialSession(session,"password").engineAdmissionMaintenanceEnabled,undefined);
});


test("ingress preference capability requires an authenticated explicit boolean",()=>{
 const base={authenticated:true,administratorId:"owner",role:"admin",authenticationMode:"password"};
 for (const mode of ["configuration-history","windows-engine"]) {
  for (const flag of [true,false]) assert.equal(parseCommercialSession({...base,haAdministrationMode:mode,ingressPreferenceAdministrationEnabled:flag},"password").ingressPreferenceAdministrationEnabled,flag);
  for (const flag of ["true",1,null,{},undefined]) assert.equal(parseCommercialSession({...base,haAdministrationMode:mode,ingressPreferenceAdministrationEnabled:flag},"password").ingressPreferenceAdministrationEnabled,undefined);
 }
 assert.throws(()=>parseCommercialSession({...base,authenticated:false,ingressPreferenceAdministrationEnabled:true},"password"));
 assert.equal(parseCommercialSession(base,"password").ingressPreferenceAdministrationEnabled,undefined);
});

 test("runtime observation capability requires an explicit authenticated boolean",()=>{
 const base={authenticated:true,administratorId:"owner",role:"admin",authenticationMode:"password"};
 for(const mode of ["windows-engine","configuration-history"]) {
  for(const flag of [true,false]) assert.equal(parseCommercialSession({...base,haAdministrationMode:mode,ingressRuntimeObservationEnabled:flag},"password").ingressRuntimeObservationEnabled,flag);
  for(const flag of [null,"true",1,undefined]) assert.equal(parseCommercialSession({...base,haAdministrationMode:mode,ingressRuntimeObservationEnabled:flag},"password").ingressRuntimeObservationEnabled,undefined);
 }
 assert.throws(()=>parseCommercialSession({...base,authenticated:false,ingressRuntimeObservationEnabled:true},"password"));
 });
