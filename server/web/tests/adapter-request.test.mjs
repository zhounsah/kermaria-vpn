import test from "node:test";
import assert from "node:assert/strict";
import { parseAdapterRequest, prepareAdapterDraft } from "../src/adapterRequest.ts";

const scope = { organizationId: "org-lab", machineId: "KVP-SPEED8-CLI",
  enrollmentId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" };
const adapter = {id: "11111111-1111-4111-8111-111111111111", generation: 1,
  kind: "l3", name: "Kermaria Speed8 L3"};
const current = {version: 1, revision: 4, scope: {
  organization_id: scope.organizationId, machine_id: scope.machineId,
  enrollment_id: scope.enrollmentId}, adapters: [adapter], profiles: [],
  permissions: {use_vpn: true, manage_adapters: false}, always_on_profile_id: null};
const now = Date.parse("2026-11-13T11:00:00Z");
const request = () => ({
  version: 1, schema: "kermaria-adapter-request-v1", mode: "LAB_ONLY",
  organizationId: scope.organizationId, machineId: scope.machineId,
  requestId: "22222222-2222-4222-8222-222222222222",
  kind: "l3", name: "Carte RC1 WPF",
  createdAt: "2026-11-13T10:59:00Z", expiresAt: "2026-11-13T11:59:00Z",
  attestation: "untrusted_request_only"
});
test("import WPF is an untrusted proposal and never creates OS resource", () => {
  const proposal = parseAdapterRequest(JSON.stringify(request()), scope, now);
  const draft = prepareAdapterDraft(current, scope, proposal,
    "33333333-3333-4333-8333-333333333333", 4);
  assert.equal(draft.revision, 5);
  assert.equal(draft.adapters.length, 2);
  assert.equal(draft.adapters[1].kind, "l3");
  assert.equal(draft.adapters[1].generation, 5);
  assert.equal(current.adapters.length, 1);
  assert.equal(draft.permissions.manage_adapters, false);
});
test("reject other organization/machine or unenrolled central scope", () => {
  assert.throws(() => parseAdapterRequest(JSON.stringify(request()), {...scope, machineId:"other"}, now));
  assert.throws(() => parseAdapterRequest(JSON.stringify(request()), {...scope, organizationId:"other"}, now));
  const proposal = parseAdapterRequest(JSON.stringify(request()), scope, now);
  assert.throws(() => prepareAdapterDraft({...current, scope:{...current.scope, enrollment_id:"other"}},
    scope, proposal, "33333333-3333-4333-8333-333333333333", 4));
});
test("reject malformed, expired, revised or untrusted documents", () => {
  assert.throws(() => parseAdapterRequest(JSON.stringify({...request(), kind:"pptp"}), scope, now));
  assert.throws(() => parseAdapterRequest(JSON.stringify({...request(), attestation:"signed_approval"}), scope, now));
  assert.throws(() => parseAdapterRequest(JSON.stringify({...request(), unsupported:true}), scope, now));
  assert.throws(() => parseAdapterRequest(JSON.stringify(request()), scope, now+4_000_000));
  assert.throws(() => parseAdapterRequest(JSON.stringify({...request(), name:"../invalid"}), scope, now));
});
test("reject duplicate name, stale revision and over-capacity", () => {
  const proposal = parseAdapterRequest(JSON.stringify(request()), scope, now);
  assert.throws(() => prepareAdapterDraft(current, scope, proposal, "33333333-3333-4333-8333-333333333333", 3));
  assert.throws(() => prepareAdapterDraft({...current, adapters:[{...adapter,name:"CARTE RC1 WPF"}]}, scope,
    proposal, "33333333-3333-4333-8333-333333333333", 4));
  assert.throws(() => prepareAdapterDraft({...current, adapters:Array(32).fill(adapter)}, scope,
    proposal, "33333333-3333-4333-8333-333333333333", 4));
});