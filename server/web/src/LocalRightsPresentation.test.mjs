import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

let server, Review, parsePreview, LanguageProvider;
before(async () => {
  server = await createServer({ server: { middlewareMode: true }, appType: "custom", logLevel: "silent" });
  ({ default: Review, localRightsPreview: parsePreview } = await server.ssrLoadModule("/src/LocalRightsPublicationReview.tsx"));
  ({ LanguageProvider } = await server.ssrLoadModule("/src/i18n.tsx"));
});

test("managed-only review describes VLAN, ACL and attachment changes without technical identifiers", () => {
  const digest = "a".repeat(64);
  const preview = { hubId: "private-hub-id", accountRevision: "10003", baseRevision: 20002, changes: [], blockers: [], removedRules: [], addedRules: [], addedBindings: [],
    managedChanges: { bindingsChanged: 2, bindingsRemoved: 1, vlanSegmentsChanged: true, ipAclChanged: true },
    review: { revision: 20003, expiresAt: 2000000000, policySha256: digest, confirmationSha256: "b".repeat(64) } };
  const html = renderToStaticMarkup(React.createElement(LanguageProvider, null, React.createElement(Review, { preview, simple: true })));
  assert.match(html, /Liaisons ajoutées ou modifiées/); assert.match(html, /Liaisons retirées/);
  assert.match(html, /Segments VLAN/); assert.match(html, /Règles ACL IP des hubs/);
  for (const value of [digest, "private-hub-id", "10003", "20002", "20003"]) assert.ok(!html.includes(value), value);
  const physical = { ...preview, physicalBridgeVlans: [37] };
  assert.deepEqual(parsePreview(physical, preview.hubId, preview.accountRevision, preview.baseRevision).physicalBridgeVlans, [37]);
  assert.throws(() => parsePreview({ ...physical, physicalBridgeVlans: [37, 37] }, preview.hubId, preview.accountRevision, preview.baseRevision));
  assert.throws(() => parsePreview({ ...physical, bridgeChanged: true }, preview.hubId, preview.accountRevision, preview.baseRevision));
});
after(async () => { await server?.close(); });

test("daily review renders rights and blockers without exposing technical policy values", () => {
  const subjectId = `local:${"1".repeat(32)}`, digest = "a".repeat(64);
  const preview = { hubId: "private-hub-id", accountRevision: "10003", baseRevision: 20002,
    changes: [{ subjectId, username: "Alice", portId: 61111, previousModes: [], nextModes: ["l2"] }],
    blockers: [{ subjectId, username: "Bob", modes: ["l3"], reason: "binding_missing" }],
    removedRules: [{ hubId: "private-hub-id", fromPort: 61111, toPort: 80000 }], addedRules: [], addedBindings: [],
    review: { revision: 20003, expiresAt: 2000000000, policySha256: digest, confirmationSha256: "b".repeat(64) } };
  const render = simple => renderToStaticMarkup(React.createElement(LanguageProvider, null, React.createElement(Review, { preview, simple })));
  const daily = render(true);
  for (const value of [digest, subjectId, "private-hub-id", "10003", "20002", "20003", "61111", "80000"]) assert.ok(!daily.includes(value), value);
  assert.match(daily, /Alice/); assert.match(daily, /Bob/); assert.match(daily, /L2/); assert.match(daily, /Liaison réseau à définir/);
  assert.match(daily, /règles de trafic seront retirées/);
  assert.ok(render(false).includes(digest));
});

test("the first VLAN review requires a matching Ethernet attachment", () => {
  const subjectId = `local:${"1".repeat(32)}`;
  const candidate = {
    hubId: "test-hub", accountRevision: "1", baseRevision: 1,
    changes: [{ subjectId, username: "Alice", portId: 27, previousModes: [], nextModes: ["l2"] }],
    blockers: [], removedRules: [], addedRules: [], createdLocalVlan: 37,
    addedBindings: [{ subjectId, portId: 27, vlanId: 37, sourceMac: "02:00:00:00:00:01", joinsEthernetSegment: true,
      routerPortId: null, neighborAddress: null }],
    review: { revision: 2, expiresAt: 2000000000, policySha256: "a".repeat(64), confirmationSha256: "b".repeat(64) }
  };
  const parse = value => parsePreview(value, "test-hub", "1", 1);
  const preview = parse(candidate);
  const html = renderToStaticMarkup(React.createElement(LanguageProvider, null, React.createElement(Review, { preview, simple: true })));
  assert.match(html, /Création du segment Ethernet · VLAN 37/);
  assert.throws(() => parse({ ...candidate, createdLocalVlan: 38 }), /invalid_review/);
  assert.throws(() => parse({ ...candidate, addedBindings: [] }), /invalid_review/);
});
