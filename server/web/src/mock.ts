import type { Audit, Capabilities, EngineSnapshot, Hub, SessionTarget } from "./api";

// UI-MOCK is explicit and never performs an HTTP request.
export const mockTokens = { admin: "KVP-DEMO-ADMIN-AAAAAAAAAAAAAAAAAAAA", auditor: "KVP-DEMO-AUDITOR-BBBBBBBBBBBBBBBBBBBB" };
export const isMockUi = () => typeof window !== "undefined" && new URLSearchParams(window.location.search).get("ui_mock") === "LAB_ONLY";
const organization = "org-demo";
const counters = () => ({ received: "126", receivedBytes: "7560", forwarded: "118", forwardedBytes: "7080", dropped: "8", rateLimited: "1", macFlaps: "0" });
let hubs: Hub[] = [{ id: "accueil-demo", name: "Accueil (d├®mo)", organization, state: "simulated" }];
let engineHubs: EngineSnapshot["hubs"] = [{ id: "hub-bureau", ports: [{ id: 1, state: "connected" }, { id: 2, state: "connected" }], counters: counters() }, { id: "hub-sauvegarde", ports: [], counters: counters() }];
let sessions: SessionTarget[] = [{ hubId: "hub-bureau", portId: 1, generation: "11111111111111111111111111111111" }, { hubId: "hub-bureau", portId: 2, generation: "22222222222222222222222222222222" }];
let audit: Audit[] = [{ At: new Date().toISOString(), Actor: "SYSTEM-MOCK", Action: "demo.init", Target: organization, Result: "simulated" }];
function role(token: string): "admin" | "auditor" {
  if (token === mockTokens.admin) return "admin";
  if (token === mockTokens.auditor) return "auditor";
  throw new Error("unauthorized");
}
function admin(token: string) { if (role(token) !== "admin") throw new Error("forbidden"); }
function idOk(id: string) { if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) throw new Error("conflict"); }
function event(action: string, target: string, reason: string) { audit.push({ At: new Date().toISOString(), Actor: "admin-demo", Action: action, Target: target, Result: "MOCK: " + reason.slice(0, 100) }); }
export function mockDashboard(token: string): { organization: string; hubs: Hub[]; audit: Audit[]; engine: EngineSnapshot; capabilities: Capabilities } {
  const r = role(token);
  return { organization, hubs: [...hubs], audit: [...audit].reverse(),
    engine: { version: 2, mode: "LAB_ONLY", organization, engineState: "available", hubs: structuredClone(engineHubs), sessions: sessions.map(s => ({ hubId: s.hubId, portId: s.portId, state: "connected" })) },
    capabilities: { mode: "LAB_ONLY", organization, role: r, permissions: r === "admin" ? ["simulate.hub.create", "engine.hub.create", "engine.hub.delete", "engine.session.disconnect"] : [], engineReadConfigured: true, engineControlConfigured: r === "admin" }
  };
}
export function mockCreateHub(token: string, id: string, name: string, reason: string) {
  admin(token); idOk(id); if (!name.trim() || hubs.some(h => h.id === id)) throw new Error("conflict");
  hubs.push({ id, name, organization, state: "simulated" }); event("mock.hub.create", id, reason);
}
export function mockCreateEngineHub(token: string, id: string, name: string, reason: string) {
  admin(token); idOk(id); if (!name.trim() || engineHubs.some(h => h.id === id)) throw new Error("conflict");
  engineHubs.push({ id, ports: [], counters: counters() }); event("mock.engine.hub.create", id, reason);
}
export function mockDeleteEngineHub(token: string, id: string, reason: string) {
  admin(token); idOk(id); const found = engineHubs.find(h => h.id === id);
  if (!found || found.ports.length) throw new Error("conflict");
  engineHubs = engineHubs.filter(h => h.id !== id); event("mock.engine.hub.delete", id, reason);
}
export function mockSessionTargets(token: string, org: string): SessionTarget[] {
  admin(token); if (org !== organization) throw new Error("forbidden"); return structuredClone(sessions);
}
export function mockDisconnectSession(token: string, target: SessionTarget, reason: string) {
  admin(token); const found = sessions.find(s => s.hubId === target.hubId && s.portId === target.portId && s.generation === target.generation);
  if (!found) throw new Error("conflict");
  sessions = sessions.filter(s => s !== found);
  const port = engineHubs.find(h => h.id === target.hubId)?.ports.find(p => p.id === target.portId);
  if (port) port.state = "disconnected";
  event("mock.session.disconnect", `${target.hubId}/${target.portId}`, reason);
}
