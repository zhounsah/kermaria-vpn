import { test } from "node:test";
import assert from "node:assert/strict";
import { attachmentPath, readAttachmentApplication, readAttachmentSnapshot, sameAttachments, sameSavedAttachments, validAttachment, validAttachmentDraft } from "./managedAttachments.ts";

test("application requires an observation for the exact saved attachment revision and hub", () => {
  const state = { state: "applied", reason: "engine_attachments_match", organizationId: "org", hubId: "hub", desiredRevision: "2" };
  assert.equal(readAttachmentApplication(state, "org", "hub", "2").state, "applied");
  assert.throws(() => readAttachmentApplication(state, "org", "hub", "3"));
  assert.throws(() => readAttachmentApplication(state, "org", "another", "2"));
  assert.throws(() => readAttachmentApplication({ ...state, reason: "publication_not_observed" }, "org", "hub", "2"));
});

const local = { kind: "local", identityId: `local:${"1".repeat(32)}`, vlanId: 21, sourceMac: "02:00:00:00:00:01", allowedModes: ["l2"] };
test("an empty MAC is accepted only in drafts, and readback verifies the assigned or retained address", () => {
  const blank = { ...local, sourceMac: "" };
  assert.ok(validAttachmentDraft(blank));
  assert.equal(validAttachment(blank), false);
  assert.equal(sameSavedAttachments([blank], [local], []), true);
  assert.equal(sameSavedAttachments([blank], [{ ...local, sourceMac: "00:11:22:33:44:55" }], []), false);
  assert.equal(sameSavedAttachments([blank], [{ ...local, vlanId: 22 }], []), false);
  assert.equal(sameSavedAttachments([blank], [{ ...local, sourceMac: "02:00:00:00:00:02" }], [local]), false);
});
const ad = { kind: "ad", identityId: "S-1-5-21-123-1001", groupSid: "S-1-5-21-123-2001", vlanId: 21, sourceMac: "02:00:00:00:00:02", allowedModes: ["l2", "l3"], neighborAddress: "192.0.2.10", joinedEthernet: true };
test("the optional bridge unicast quota is saved only for explicit L2 account attachments", () => {
  const tuned = { ...local, maxUnicastFramesPerSecond: 1200 };
  assert.ok(validAttachment(tuned));
  assert.ok(validAttachment({ ...ad, allowedModes: ["l2"], neighborAddress: null, maxUnicastFramesPerSecond: 1200 }));
  assert.equal(validAttachment({ ...ad, maxUnicastFramesPerSecond: 1200 }), false);
  assert.equal(validAttachment({ ...local, maxUnicastFramesPerSecond: 0 }), false);
  assert.equal(validAttachment({ ...local, maxUnicastFramesPerSecond: 65537 }), false);
  assert.equal(sameAttachments([tuned], [local]), false);
  assert.equal(sameSavedAttachments([tuned], [local], [local]), false);
});
test("a direct AD account can explicitly omit the group condition", () => {
  assert.equal(validAttachment({ ...ad, groupSid: null }), true);
  assert.equal(validAttachment({ ...ad, groupSid: undefined }), true);
  assert.equal(sameAttachments([ad], [{ ...ad, groupSid: null }]), false);
});
test("group configuration preserves the L2, scope and verified membership count contract", () => {
  const group = { kind: "ad_group", identityId: ad.groupSid, sourceMac: "", vlanId: 21, allowedModes: ["l2"], joinedEthernet: true };
  const saved = { ...group, groupDisplayName: "VPN users" };
  const response = { revision: "3", attachments: [saved], groupMemberCounts: { [ad.groupSid]: 2 } };
  assert.equal(readAttachmentSnapshot(response).groupMemberCounts[ad.groupSid], 2);
  assert.throws(() => readAttachmentSnapshot({ revision: "3", attachments: [saved] }));
  assert.throws(() => readAttachmentSnapshot({ ...response, groupMemberCounts: { [ad.groupSid]: 129 } }));
  assert.equal(sameSavedAttachments([group], [saved], []), true);
  assert.equal(sameAttachments([group], [saved]), false);
  assert.equal(validAttachment({ ...group, sourceMac: "02:00:00:00:00:08" }), false);
  assert.equal(validAttachment({ ...group, allowedModes: ["l3"] }), false);
  assert.equal(validAttachment({ ...group, automaticBridgeMembership: true }), false);
  assert.equal(validAttachment({ ...group, automaticMembership: true, automaticBridgeMembership: true }), true);
  assert.equal(sameAttachments([group], [{ ...group, automaticMembership: true, automaticBridgeMembership: true }]), false);
});
const certificate = { kind: "certificate", identityId: "identity-1", certificateDerBase64: "MAE=", vlanId: 21, sourceMac: "02:00:00:00:00:03", allowedModes: ["l2"] };
test("accepts the three scoped attachment kinds and preserves the revision", () => {
  const value = { revision: "12", attachments: [local, ad, certificate] };
  assert.deepEqual(readAttachmentSnapshot(value), value);
  assert.equal(attachmentPath("org name", "hub/1"), "/api/v1/policy-authoring/managed-attachments/org%20name/hub%2F1");
});
test("rejects invalid fields and prevents an unsafe whole-list rewrite", () => {
  for (const row of [{ ...ad, groupSid: "" }, { ...ad, neighborAddress: "999.0.0.1" }, { ...local, sourceMac: "01:00:00:00:00:01" }, { ...local, vlanId: 4095 }, { ...certificate, certificateDerBase64: "bad!" }, { ...local, portId: 3 }, { ...local, allowedModes: ["l2", "l2"] }]) assert.equal(validAttachment(row), false);
  assert.throws(() => readAttachmentSnapshot({ revision: "1", attachments: [{ ...local, unknown: true }] }));
});
test("readback comparison accepts ordering only and catches changed rights", () => {
  assert.equal(sameAttachments([local, ad], [{ ...ad, allowedModes: ["l3", "l2"] }, { ...local, sourceMac: local.sourceMac.toUpperCase(), joinedEthernet: false }]), true);
  assert.equal(sameAttachments([local], [{ ...local, vlanId: 22 }]), false);
});
