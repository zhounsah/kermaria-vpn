import {test} from "node:test";
import assert from "node:assert/strict";
import {parseIngressRuntime,compareIngressPreference,fetchIngressRuntime} from "../src/ingressRuntimeApi.ts";
const scope="a".repeat(64);
const valid=()=>({schema:"kermaria-ingress-runtime-v1",scope,configSha256:"b".repeat(64),observedAtUtc:"2026-11-25T10:20:30.1234567+00:00",listenerBound:true,selectionReady:true,preferredBackendId:"a",preferenceRevision:2,backends:[{backendId:"a",ready:true,activeRelays:1,observationAgeMs:10},{backendId:"b",ready:false,activeRelays:0,observationAgeMs:null}]});
const preference=()=>({scope,allowedBackendIds:["a","b"],revision:2,preferredBackendId:"a"});
test("accepts UTC and static or absent preference without a client clock check",()=>{
 assert.deepEqual(parseIngressRuntime(valid()),valid());
 for(const time of ["2000-01-01T00:00:00Z","2099-01-01T00:00:00.123Z"]) assert.equal(parseIngressRuntime({...valid(),observedAtUtc:time}).observedAtUtc,time);
 assert.equal(parseIngressRuntime({...valid(),preferenceRevision:null}).preferenceRevision,null);
 assert.equal(parseIngressRuntime({...valid(),listenerBound:false,selectionReady:false,preferredBackendId:null,preferenceRevision:null}).preferredBackendId,null);
});
test("rejects malformed and inconsistent observations",()=>{
 const cases=[{extra:1},{schema:"other"},{scope:"A".repeat(64)},{configSha256:"bad"},{observedAtUtc:"2026-02-30T00:00:00Z"},{observedAtUtc:"2026-01-01T00:00:00+01:00"},{listenerBound:false},{preferredBackendId:"other"},{preferredBackendId:null},{preferenceRevision:0},{preferenceRevision:Number.MAX_SAFE_INTEGER+1},{backends:[]},{backends:Array(33).fill(valid().backends[0])}];
 for(const change of cases) assert.throws(()=>parseIngressRuntime({...valid(),...change}),JSON.stringify(change));
 for(const change of [{backendId:""},{backendId:"a\n"},{ready:true,observationAgeMs:null},{activeRelays:-1},{activeRelays:1.5},{observationAgeMs:Number.MAX_SAFE_INTEGER+1},{extra:true}]) assert.throws(()=>parseIngressRuntime({...valid(),backends:[{...valid().backends[0],...change}]}));
 assert.throws(()=>parseIngressRuntime({...valid(),backends:[valid().backends[0],valid().backends[0]]}));
 assert.throws(()=>parseIngressRuntime({...valid(),backends:[{...valid().backends[0],activeRelays:10000},{...valid().backends[1],activeRelays:1}]}));
 assert.throws(()=>parseIngressRuntime({...valid(),backends:valid().backends.map(b=>({...b,ready:false}))}));
});
test("compares same scope and ordered backends only with active dynamic revision",()=>{
 const r=valid(), p=preference();
 assert.equal(compareIngressPreference(r,p),"matches"); assert.equal(compareIngressPreference(r,{...p,revision:3}),"different"); assert.equal(compareIngressPreference(r,{...p,preferredBackendId:"b"}),"different");
 assert.equal(compareIngressPreference(r,{...p,scope:"c".repeat(64)}),"scope-mismatch"); assert.equal(compareIngressPreference(r,{...p,allowedBackendIds:["b","a"]}),"backends-mismatch"); assert.equal(compareIngressPreference({...r,preferenceRevision:null},p),"not-dynamic");
 assert.equal(compareIngressPreference(r,{...p,revision:0,preferredBackendId:null}),"not-dynamic");
});
test("GET uses session credentials and keeps 503 unavailable",async()=>{
 const previous=globalThis.fetch; const ctrl=new AbortController();
 try {globalThis.fetch=async(url,options)=>{assert.equal(url,"/api/v1/engine-setup/ingress/relay/runtime");assert.equal(options.method,"GET");assert.equal(options.credentials,"same-origin");assert.equal(options.cache,"no-store");assert.equal(options.signal,ctrl.signal);assert.equal(options.headers.Authorization,"Bearer token");return new Response(JSON.stringify(valid()));};
 assert.deepEqual(await fetchIngressRuntime("token",ctrl.signal),valid()); globalThis.fetch=async()=>new Response('{"available":false}',{status:503});await assert.rejects(fetchIngressRuntime(""),/http_503/);
 globalThis.fetch=async()=>new Response("x".repeat(65537));await assert.rejects(fetchIngressRuntime(""),/invalid_ingress_runtime/);
 } finally {globalThis.fetch=previous;}
});
