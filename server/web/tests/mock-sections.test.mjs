import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

test("UI-MOCK : les quatre rubriques manquantes ont un contenu", async () => {
  const vite = await createServer({ configFile: false, server: { middlewareMode: true }, appType: "custom" });
  try {
    const { MockSections } = await vite.ssrLoadModule("/src/MockSections.tsx");
    for (const [page, label] of [["servers","Serveurs"],["identities","Annuaire"],["policies","ACL"],["settings","Param"]]) {
      const html = renderToStaticMarkup(React.createElement(MockSections, { page, role: "admin" }));
      assert.match(html, new RegExp(label), page);
      assert.match(html, /Donn/);
    }
    const auditor = renderToStaticMarkup(React.createElement(MockSections, { page: "identities", role: "auditor" }));
    assert.match(auditor, /disabled=""/, "auditor cannot add an identity");
  } finally { await vite.close(); }
});
