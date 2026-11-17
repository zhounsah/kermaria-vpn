import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {verifyProfileDownload,safeProfileFilename} from "./profileDownload.ts";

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
