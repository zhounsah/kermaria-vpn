import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";
import { parseAdResults, readDirectoryGroupMembers } from "./adAttachmentSearch.ts";

const userSid = "S-1-5-21-10-20-30-1001", groupSid = "S-1-5-21-10-20-30-2001";
const scope = { available: true, source: "active_directory", organizationId: "org", authorizationCreated: false };
const users = [{ subjectId: userSid, principal: "alice@example.test", displayName: "Alice", enabled: true }];
const groups = [{ groupSid, displayName: "VPN users" }];
test("profile member listing is scoped to the saved group revision", () => {
  const target = { organizationId: "org", hubId: "hub", groupSid, revision: "12" };
  const member = { subjectId: userSid, principal: "alice@example.test", displayName: "Alice", sourceMac: "02:00:00:00:00:01" };
  const response = { ...target, members: [member] };
  assert.deepEqual(readDirectoryGroupMembers(response, target), [member]);
  for (const change of [{ revision: "13" }, { hubId: "other" }, { groupSid: userSid }, { members: [member, member] },
      { members: [{ ...member, sourceMac: "03:00:00:00:00:01" }] }])
    assert.throws(() => readDirectoryGroupMembers({ ...response, ...change }, target));
});
test("AD searches accept only verified scope and their expected identity shape", () => {
  assert.deepEqual(parseAdResults({ ...scope, users }, "org", "users"), users);
  assert.deepEqual(parseAdResults({ ...scope, groups }, "org", "groups"), groups);
  for (const change of [{ organizationId: "other" }, { source: "other" }, { available: false }, { authorizationCreated: true }]) {
    assert.throws(() => parseAdResults({ ...scope, ...change, users }, "org", "users"));
    assert.throws(() => parseAdResults({ ...scope, ...change, groups }, "org", "groups"));
  }
  for (const invalid of [[{ ...users[0], subjectId: "S-1-5-21-10-20-30-4294967296" }], [{ ...users[0], enabled: "true" }], [users[0], users[0]]])
    assert.throws(() => parseAdResults({ ...scope, users: invalid }, "org", "users"));
  for (const invalid of [[{ ...groups[0], groupSid: "S-1-5-32-544" }], [{ ...groups[0], displayName: "" }], [groups[0], groups[0]]])
    assert.throws(() => parseAdResults({ ...scope, groups: invalid }, "org", "groups"));
});

let server, Selector, LanguageProvider;
before(async () => {
  server = await createServer({ server: { middlewareMode: true }, appType: "custom", logLevel: "silent" });
  ({ default: Selector } = await server.ssrLoadModule("/src/AdAttachmentSelector.tsx"));
  ({ LanguageProvider } = await server.ssrLoadModule("/src/i18n.tsx"));
});
after(async () => { await server?.close(); });
test("saved AD identities remain selectable without visible SID or manual SID field", () => {
  const html = renderToStaticMarkup(React.createElement(LanguageProvider, null, React.createElement(Selector, { organizationId: "org", token: "", userSid, groupSid, onUserChange() {}, onGroupChange() {} })));
  const text = html.replace(/<[^>]*>/g, " ");
  assert.match(text, /Utilisateur AD enregistré/); assert.match(text, /Groupe AD enregistré/);
  assert.ok(!text.includes(userSid)); assert.ok(!text.includes(groupSid));
  assert.doesNotMatch(html, /<input[^>]+value="S-1-/);
});
