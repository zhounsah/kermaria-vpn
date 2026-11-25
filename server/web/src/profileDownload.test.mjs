import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {verifyProfileDownload,safeProfileFilename,verifyCertificateReview} from "./profileDownload.ts";

const expected={profileSha256:"a".repeat(64),profileId:"id-one",authentication:"CommercialCertificate",rootEmbedded:true,rootDerBase64:"AQID"};
function reply(profile){const bytes=Buffer.from(JSON.stringify({Mode:"ACTIVE_CANDIDATE",Profiles:[profile]}));return {profileSha256:expected.profileSha256,documentSha256:createHash("sha256").update(bytes).digest("hex"),profileDocumentBase64:bytes.toString("base64"),downloadFileName:"../../profile.json",clientInstalled:false,policySigned:false,rootImportedToSystem:false};}
const profile={Id:"id-one",Authentication:"CommercialCertificate",TrustedRootDerBase64:"AQID"};
test("verified profile bytes are exact and filename is a safe basename",async()=>{const r=reply(profile);const value=await verifyProfileDownload(r,expected);assert.equal(Buffer.from(value.bytes).toString("base64"),r.profileDocumentBase64);assert.equal(value.filename,"profile.json");assert.equal(safeProfileFilename("../../evil.exe"),"kermaria-profile.json");});
test("wrong digest, unexpected secrets or root choice are refused",async()=>{
 await assert.rejects(verifyProfileDownload({...reply(profile),documentSha256:"0".repeat(64)},expected),/document_digest_mismatch/);
 await assert.rejects(verifyProfileDownload(reply({...profile,TrustedRootDerBase64:"BAUG"}),expected),/profile_review_mismatch/);
 await assert.rejects(verifyProfileDownload(reply({...profile,PrivateKey:"do-not-include"}),expected),/unexpected_sensitive_field/);
 await assert.rejects(verifyProfileDownload(reply(profile),{...expected,rootEmbedded:false}),/profile_review_mismatch/);
 const absent={Id:"id-one",Authentication:"CommercialCertificate"};assert.ok(await verifyProfileDownload(reply(absent),{...expected,rootEmbedded:false}));
});

const pin = byte => createHash("sha256").update(Buffer.from([byte])).digest("hex").toUpperCase();
const der = byte => Buffer.from([byte]).toString("base64");
test("certificate review binds ordered uploaded bytes and rejects malformed or duplicate pins", async()=>{
 assert.deepEqual(await verifyCertificateReview(der(1),[der(2),der(3)],pin(1),[pin(2),pin(3)]),[pin(2),pin(3)]);
 assert.deepEqual(await verifyCertificateReview(der(1),[],pin(1),null),[]);
 for(const [primary, extra, scalar, response] of [
  [der(1),[der(2),der(3)],pin(1),[pin(3),pin(2)]], [der(1),[der(2)],pin(3),[pin(2)]],
  [der(1),[der(2)],pin(1),null], [der(1),[],pin(1),[]],
  [der(1),[der(2),der(2)],pin(1),[pin(2),pin(2)]], [der(1),[der(1)],pin(1),[pin(1)]],
  [der(1),[der(2)],pin(1),["bad"]], [der(1),[der(2),der(3),der(4),der(5)],pin(1),[pin(2),pin(3),pin(4),pin(5)]],
  [der(1),[Buffer.alloc(8193).toString("base64")],pin(1),[pin(2)]],
 ]) await assert.rejects(verifyCertificateReview(primary,extra,scalar,response));
});
test("download requires exact reviewed extra pins for each endpoint, including legacy verifier",async()=>{
 const endpoints=[{address:"192.0.2.1",port:443,serverCertificateSha256:pin(1),additionalServerCertificateSha256:[pin(2),pin(3)]},{address:"192.0.2.2",port:443,serverCertificateSha256:pin(4),additionalServerCertificateSha256:[pin(5)]}];
 const candidate={...profile,TransportRemoteIp:endpoints[0].address,TransportRemotePort:443,TlsServerCertificateSha256:pin(1),TlsEndpoints:[{Address:endpoints[0].address,Port:443,AdditionalServerCertificateSha256:[pin(2),pin(3)]},{Address:endpoints[1].address,Port:443,ServerCertificateSha256:pin(4),AdditionalServerCertificateSha256:[pin(5)]}]};
 assert.ok(await verifyProfileDownload(reply(candidate),{...expected,endpoints}));
 const variants=[
  [[pin(3),pin(2)],[pin(5)]], [[pin(2)],[pin(5)]], [[pin(2),pin(3)],undefined],
  [[pin(2),pin(3)],[pin(2)]], [[pin(2),pin(2)],[pin(5)]], [[pin(1)],[pin(5)]],
  [null,[pin(5)]], [[],[pin(5)]], [["bad"],[pin(5)]], [[pin(2),pin(3)],[pin(5),pin(3)]]
 ];
 for(const [primary,fallback] of variants){
  const entries=candidate.TlsEndpoints.map((e,i)=>({...e,AdditionalServerCertificateSha256:i?fallback:primary}));
  if(primary===undefined)delete entries[0].AdditionalServerCertificateSha256;
  if(fallback===undefined)delete entries[1].AdditionalServerCertificateSha256;
  await assert.rejects(verifyProfileDownload(reply({...candidate,TlsEndpoints:entries}),{...expected,endpoints}),/profile_endpoint_review_mismatch/);
 }
 await assert.rejects(verifyProfileDownload(reply(candidate),expected),/profile_endpoint_review_mismatch/);
 await assert.rejects(verifyProfileDownload(reply(candidate),{...expected,endpoints:endpoints.map(({additionalServerCertificateSha256,...e})=>e)}),/profile_endpoint_review_mismatch/);
});

test("primary extra pins are never inherited by a fallback", async()=>{
 const endpoints=[{address:"192.0.2.1",port:443,serverCertificateSha256:pin(1),additionalServerCertificateSha256:[pin(2)]},{address:"192.0.2.2",port:443,serverCertificateSha256:pin(1)}];
 const entries=[{Address:endpoints[0].address,Port:443,AdditionalServerCertificateSha256:[pin(2)]},{Address:endpoints[1].address,Port:443}];
 const candidate={...profile,TransportRemoteIp:endpoints[0].address,TransportRemotePort:443,TlsServerCertificateSha256:pin(1),TlsEndpoints:entries};
 assert.ok(await verifyProfileDownload(reply(candidate),{...expected,endpoints}));
 await assert.rejects(verifyProfileDownload(reply({...candidate,TlsEndpoints:[entries[0],{...entries[1],AdditionalServerCertificateSha256:[pin(2)]}]}),{...expected,endpoints}),/profile_endpoint_review_mismatch/);
 await assert.rejects(verifyProfileDownload(reply({...candidate,TlsEndpoints:[{Address:endpoints[0].address,Port:443,additionalServerCertificateSha256:[pin(2)]},entries[1]]}),{...expected,endpoints}),/profile_endpoint_review_mismatch/);
 assert.ok(await verifyProfileDownload(reply({...profile,TlsEndpoints:null}),expected));
});
