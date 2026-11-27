import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { parseProtocolSnapshot, protocolRuntime, readProtocolSnapshot } from "./commercialProtocols.ts";

test("new protocol contract preserves unavailable organization storage",()=>{
 const body={available:true,source:"compiled_contract_and_engine_listeners",runtimeAvailable:false,reason:"engine_connection_configuration_unavailable",organizations:null,protocols:[{id:"tls-tcp",implementation:"available",qualification:"unverified",reason:"runtime_per_organization"}]};
 const parsed=parseProtocolSnapshot(body);assert.equal(parsed.organizations,null);assert.equal(parsed.reason,body.reason);
 assert.equal(protocolRuntime(parsed, parsed.protocols[0]).state, "unknown");
 assert.throws(()=>parseProtocolSnapshot({...body,organizations:[],reason:"engine_connection_configuration_unavailable"}));
 assert.throws(()=>parseProtocolSnapshot({...body,runtimeAvailable:true}));
});
test("new protocol contract preserves observed listener counters exactly",()=>{
 const listener={id:"one",instanceId:"one_instance",type:"tls_tcp",bind:"127.0.0.1",port:443,state:"listening",activeSessions:"0",framesSent:"18446744073709551615",framesReceived:"2",bytesSent:"3",bytesReceived:"4"};
 const body={available:true,source:"compiled_contract_and_engine_listeners",runtimeAvailable:true,reason:null,organizations:[{organizationId:"example",state:"observed",data:{revision:"1",listeners:[listener]}},{organizationId:"other",state:"unavailable",data:null}],protocols:[{id:"tls-tcp",implementation:"available",qualification:"unverified",reason:"runtime_per_organization"}]};
 const parsed=parseProtocolSnapshot(body);
 assert.equal(parsed.organizations[0].data.listeners[0].framesSent,"18446744073709551615");
 assert.deepEqual(protocolRuntime(parsed, parsed.protocols[0]), { state: "listening", listeners: [listener] });
 assert.equal(protocolRuntime(parsed, { id: "quic", implementation: "unavailable", qualification: "unverified", reason: "fixture" }).state, "paused");
 assert.throws(()=>parseProtocolSnapshot({...body,organizations:[{organizationId:"other",state:"unavailable",data:{revision:"1",listeners:[]}}]}));
});
test("stopped listeners retain only bounded known unavailable metrics",()=>{
 const listener={id:"one",instanceId:"one_instance",type:"tls_tcp",bind:"127.0.0.1",port:443,state:"stopped",activeSessions:"0",framesSent:"0",framesReceived:"0",bytesSent:"0",bytesReceived:"0",metricsUnavailable:["connections_accepted","admissions_rejected","connections_dropped"]};
 const body={available:true,source:"compiled_contract_and_engine_listeners",runtimeAvailable:true,reason:null,organizations:[{organizationId:"example",state:"observed",data:{revision:"1",listeners:[listener]}}],protocols:[]};
 assert.equal(protocolRuntime(parseProtocolSnapshot(body), { id: "tls-tcp", implementation: "available", qualification: "unverified", reason: "fixture" }).state, "stopped");
 assert.deepEqual(parseProtocolSnapshot(body).organizations[0].data.listeners[0].metricsUnavailable,listener.metricsUnavailable);
 for(const invalid of [["connections_accepted","connections_accepted"],["invented_metric"],null,["connections_accepted","admissions_rejected","connections_dropped","other"]]){const copy=structuredClone(body);copy.organizations[0].data.listeners[0].metricsUnavailable=invalid;assert.throws(()=>parseProtocolSnapshot(copy));}
 const old=structuredClone(body);delete old.organizations[0].data.listeners[0].metricsUnavailable;assert.equal(parseProtocolSnapshot(old).organizations[0].data.listeners[0].metricsUnavailable,undefined);
});

// Point this only at an isolated, explicitly configured commercial host.
// The token is read from a file and is never printed or stored in a fixture.
test("commercial protocols API contract", {skip:!process.env.KERMARIA_PROTOCOLS_TEST_URL}, async () => {
  const base=process.env.KERMARIA_PROTOCOLS_TEST_URL;
  const token=(await readFile(process.env.KERMARIA_PROTOCOLS_TEST_TOKEN_FILE,"utf8")).trim();
  const originalFetch=globalThis.fetch;
  try {
    globalThis.fetch=(path,options)=>originalFetch(new URL(path,base),options);
    const response=await originalFetch(new URL("/api/v1/administration/protocols",base),{headers:{Authorization:`Bearer ${token}`},cache:"no-store"});
    if(response.status===503){
      const error=await response.json();
      assert.equal(error.available,false);assert.equal(error.reason,"engine_connection_configuration_unavailable");
      await assert.rejects(readProtocolSnapshot(token),/HTTP 503/);
      return;
    }
    assert.equal(response.status,200);
    const body=await response.json();const parsed=parseProtocolSnapshot(body);
    assert.equal(body.source,"compiled_contract_and_engine_listeners");
    const second=await readProtocolSnapshot(token);
    assert.deepEqual(second.protocols,parsed.protocols);
    if(parsed.organizations===null){assert.equal(parsed.runtimeAvailable,false);assert.equal(parsed.reason,"engine_connection_configuration_unavailable");}
    else for(const org of parsed.organizations)if(org.state!=="observed")assert.equal(org.data,null);
  } finally {globalThis.fetch=originalFetch;}
});
