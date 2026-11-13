import test from "node:test";
import assert from "node:assert/strict";
import { currentManagedObservation } from "../src/managedObservation.ts";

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
