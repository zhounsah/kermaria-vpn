import { auditHeaders } from "./auditReason.ts";

export type IngressVipState = { clusterId: string; generation: number; localNode: string; peerNode: string; role: 2; epoch: number; holder: string; phase: 1 | 2 | 3 | 4; transfer: string };
export type IngressVipStatus = { scope: "ingress-vip"; peerListenerRunning: boolean; journalInitialized: boolean; state: IngressVipState | null; presence: "absent" | "present" | "conflict" | null; localPermit: boolean; relayAdmissionPublished: boolean; serviceAddress: string; prefixLength: number };
export type IngressVipOperation = "initialize" | "acquire" | "release" | "finish-release";
const route = "/api/v1/ha/ingress-vip";
const zero = "00000000-0000-0000-0000-000000000000";
const obj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const positive = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(v);
const uuid = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const ipv4 = (v: unknown): v is string => typeof v === "string" && /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(v) && v.split(".").every(n => Number(n) <= 255);
function validState(v: unknown): v is IngressVipState {
  if (!obj(v) || !id(v.clusterId) || !positive(v.generation) || !id(v.localNode) || !id(v.peerNode) || v.localNode.toLowerCase() === v.peerNode.toLowerCase() || v.role !== 2 || !positive(v.epoch) || !uuid(v.transfer) || (v.holder !== v.localNode && v.holder !== v.peerNode)) return false;
  switch (v.phase) {
    case 1: return v.epoch === 1 && v.transfer === zero;
    case 2: return v.holder === v.localNode;
    case 3: return v.holder === v.localNode && v.transfer !== zero;
    case 4: return v.holder === v.peerNode && v.transfer !== zero;
    default: return false;
  }
}
function validStatus(v: unknown): v is IngressVipStatus {
  if (!obj(v) || v.scope !== "ingress-vip" || typeof v.peerListenerRunning !== "boolean" || typeof v.journalInitialized !== "boolean" || typeof v.localPermit !== "boolean" || typeof v.relayAdmissionPublished !== "boolean" || ![null, "absent", "present", "conflict"].includes(v.presence as never) || !ipv4(v.serviceAddress) || typeof v.prefixLength !== "number" || !Number.isInteger(v.prefixLength) || v.prefixLength < 0 || v.prefixLength > 32 || !(v.state === null || validState(v.state)) || v.journalInitialized !== (v.state !== null)) return false;
  return !v.localPermit || (obj(v.state) && v.state.phase === 2 && v.state.holder === v.state.localNode);
}
function requireStatus(v: unknown): asserts v is IngressVipStatus { if (!validStatus(v)) throw new Error("invalid_ingress_vip_status"); }
async function request(token: string, path: string, init: RequestInit = {}): Promise<unknown> {
  const response = await fetch(path, { ...init, credentials: "same-origin", cache: "no-store", headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...init.headers } });
  if (!response.ok) {
    const fault: unknown = await response.json().catch(() => null);
    const code = response.status !== 401 && response.status !== 403 && obj(fault) && typeof fault.error === "string" && /^[a-z_]{1,80}$/.test(fault.error) ? fault.error : `http_${response.status}`;
    throw new Error(code);
  }
  return response.json();
}
export async function fetchIngressVip(token: string, signal?: AbortSignal): Promise<IngressVipStatus> {
  const data = await request(token, route, { signal }); requireStatus(data); return data;
}
export function ingressVipOperations(status: IngressVipStatus): IngressVipOperation[] {
  requireStatus(status);
  if (!status.peerListenerRunning) return [];
  const s = status.state;
  if (!s) return ["initialize"];
  const actions: IngressVipOperation[] = [];
  if (!status.localPermit && (s.phase === 1 || s.phase === 2 || s.phase === 4) &&
      (status.presence === "absent" || status.presence === "present" && s.phase === 2 && s.holder === s.localNode)) actions.push("acquire");
  if (status.localPermit) actions.push("release");
  if (s.phase === 3) actions.push("finish-release");
  return actions;
}
export async function runIngressVipOperation(token: string, operation: IngressVipOperation, status: IngressVipStatus, reason: string, signal?: AbortSignal): Promise<{ operationId: string; state: IngressVipState }> {
  if (!ingressVipOperations(status).includes(operation)) throw new Error("ingress_vip_operation_unavailable");
  if (typeof reason !== "string" || !reason.trim() || reason.length > 1024 || /[\x00-\x1f\x7f-\x9f]/.test(reason)) throw new Error("ingress_vip_audit_reason_required");
  const path = operation === "finish-release" ? `${operation}/${status.state!.transfer}` : operation;
  const data = await request(token, `${route}/${path}`, { method: "POST", signal, headers: auditHeaders(reason) });
  if (!obj(data) || !uuid(data.operationId) || data.operationId === zero || !validState(data.state) || data.state.phase !== (operation === "initialize" ? 1 : operation === "acquire" ? 2 : 4)) throw new Error("invalid_ingress_vip_response");
  const previous = status.state;
  const expectedEpoch = previous && previous.epoch + Number(operation !== "acquire" || previous.holder !== previous.localNode);
  if (previous && (data.state.clusterId !== previous.clusterId || data.state.generation !== previous.generation || data.state.epoch !== expectedEpoch || data.state.localNode !== previous.localNode || data.state.peerNode !== previous.peerNode || (operation === "finish-release" && data.state.transfer !== previous.transfer))) throw new Error("invalid_ingress_vip_response");
  if (operation === "acquire" && previous) {
    const resumed = previous.holder === previous.localNode;
    const transferMatches = resumed ? data.state.transfer === previous.transfer : data.state.transfer !== zero && data.state.transfer !== previous.transfer;
    if (!transferMatches) throw new Error("invalid_ingress_vip_response");
  }
  if (operation === "release" && data.state.transfer === previous?.transfer) throw new Error("invalid_ingress_vip_response");
  return { operationId: data.operationId, state: data.state };
}
