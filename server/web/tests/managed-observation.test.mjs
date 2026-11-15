import test from "node:test";
import assert from "node:assert/strict";
import { currentManagedObservation, managedRevisionStatus } from "../src/managedObservation.ts";

test("une connexion exige un canal actif et deux horodatages récents de la même révision", () => {
  const now = Date.parse("2026-11-13T00:00:00Z");
  const recent = new Date(now - 30000).toISOString();
  const stale = new Date(now - 76000).toISOString();
  assert.equal(currentManagedObservation(true, recent, recent, 3, 3, now), true);
  for (const [online, received, observed, desired, revision] of [
    [false, recent, recent, 3, 3], [true, stale, recent, 3, 3], [true, recent, stale, 3, 3],
    [true, recent, recent, 4, 3], [true, null, recent, 3, 3], [true, recent, "incorrect", 3, 3],
    [true, recent, new Date(now + 6000).toISOString(), 3, 3], [true, recent, recent, undefined, undefined]
  ]) assert.equal(currentManagedObservation(online, received, observed, desired, revision, now), false);
});

test("la révision confirmée exige l'accord du journal et d'une observation actuelle appliquée", () => {
  const observation = { appliedRevision: 4, status: "applied" };
  assert.equal(managedRevisionStatus(4, 4, observation), "Révision 4 confirmée par le poste");
  assert.equal(managedRevisionStatus(4, 4, null), "Application actuelle non confirmée");
  assert.equal(managedRevisionStatus(4, 3, observation), "Révisions du journal et du poste incohérentes");
  assert.equal(managedRevisionStatus(4, 4, { ...observation, appliedRevision: 3 }), "Révisions du journal et du poste incohérentes");
  assert.equal(managedRevisionStatus(4, 3, { appliedRevision: 3, status: "applied" }), "Révision demandée en attente d’application");
  assert.equal(managedRevisionStatus(4, 4, { ...observation, status: "pending" }), "Application en attente");
  assert.equal(managedRevisionStatus(4, 4, { ...observation, status: "failed" }), "Application en échec");
  assert.equal(managedRevisionStatus(4, 4, { ...observation, status: "unknown" }), "Application actuelle non confirmée");
  assert.equal(managedRevisionStatus(undefined, null, observation), "Application actuelle non confirmée");
});
