import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { parseAdapterRequest, prepareAdapterDraft } from "../../server/web/src/adapterRequest.ts";

if (process.argv.length !== 4) {
  throw new Error("Usage: node Verify-NativeAdapterRequest.mjs CLIENT_REQUEST_JSON LIVE_REV4_SANITIZED_JSON");
}
const bytes = readFileSync(process.argv[2]);
const liveBytes = readFileSync(process.argv[3]);
const current = JSON.parse(liveBytes.toString("utf8"));
const scope = {
  organizationId: current.scope.organization_id,
  machineId: current.scope.machine_id,
  enrollmentId: current.scope.enrollment_id
};
assert.equal(current.revision, 4, "expected actual LAB revision 4");
assert.equal(current.adapters.length, 2);
const request = parseAdapterRequest(bytes.toString("utf8"), scope, Date.now());
assert.equal(request.kind, "l3");
assert.equal(request.attestation, "untrusted_request_only");
assert.equal(request.machineId, "KVP-SPEED8-CLI");
assert.equal(request.organizationId, "org-lab");
const inputBefore = JSON.stringify(current);
const draft = prepareAdapterDraft(current, scope, request, randomUUID(), current.revision);
assert.equal(draft.revision, 5);
assert.equal(draft.adapters.length, 3);
assert.equal(draft.adapters[2].kind, request.kind);
assert.equal(draft.adapters[2].name, request.name);
assert.equal(JSON.stringify(current), inputBefore, "must not mutate current live snapshot");
assert.throws(() => parseAdapterRequest(JSON.stringify({...request, machineId: "foreign-machine"}), scope, Date.now()));
assert.throws(() => parseAdapterRequest(JSON.stringify({...request, attestation: "signed_approval"}), scope, Date.now()));
assert.throws(() => prepareAdapterDraft({...current, revision: 3}, scope, request, randomUUID(), 4));
console.log(JSON.stringify({
  result: "PASS_NATIVE_EXPORT_WEB_IMPORT_CONTRACT",
  nativeRequestSha256: createHash("sha256").update(bytes).digest("hex"),
  liveSnapshotSha256: createHash("sha256").update(liveBytes).digest("hex"),
  machine: scope.machineId, organization: scope.organizationId,
  baseRevision: current.revision, draftRevision: draft.revision,
  originalAdapters: current.adapters.length, preparedAdapters: draft.adapters.length,
  requestedKind: request.kind, approval: "PENDING_OPERATOR_NO_PUBLICATION"
}));