import test from "node:test";
import assert from "node:assert/strict";
import { ListenerRequests, newListenerDraft, parseListenerConfig, parseListenerStatus } from "../src/listenerApi.ts";

test("WSS données distinct, collision TCP refusée et numéro UDP conservé", () => {
  const tls = { id: "tls", enabled: true, type: "tls_tcp", bind: "127.0.0.1", port: 443, certificate_ref: "configured" };
  const wss = { ...tls, id: "wss", type: "wss_data", port: 8443 };
  const configuration = { schema_version: 1, revision: 9, listeners: [tls, wss] };
  assert.deepEqual(parseListenerConfig(configuration), configuration);
  assert.throws(() => parseListenerConfig({ ...configuration, listeners: [tls, { ...wss, port: 443 }] }));
  assert.doesNotThrow(() => parseListenerConfig({ ...configuration, listeners: [tls, { ...tls, id: "legacy", type: "quic_udp" }] }));
  const status = { version: 1, mode: "LAB_ONLY", organization_id: "org-lab", revision: 9, configuration,
    listeners: [{ id: "wss", instance_id: "wss-epoch", type: "wss_data", bind: "127.0.0.1", port: 8443, state: "disabled", last_error: null,
      active_sessions: 0, frames_sent: 0, frames_received: 0, bytes_sent: 0, bytes_received: 0 }] };
  assert.deepEqual(parseListenerStatus(status, "org-lab"), status);
  assert.throws(() => parseListenerStatus(status, "other-org"));
  assert.throws(() => parseListenerConfig({ ...configuration, listeners: [tls, { ...wss, type: "wss_management" }] }));
});

test("nouveau listener TLS 443 incomplet, configurations explicites conservées à l'envoi", async t => {
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  const quic = { id: "existing", enabled: true, type: "quic_udp", bind: "127.0.0.1", port: 8042, certificate_ref: "configured" };
  const configuration = { schema_version: 1, revision: 7, listeners: [quic] };
  const draft = newListenerDraft();
  assert.deepEqual(draft, { id: "", enabled: false, type: "tls_tcp", bind: "", port: 443, certificate_ref: "" });
  assert.throws(() => parseListenerConfig({ ...configuration, listeners: [quic, draft] }), /invalide/);
  const tls = { ...draft, id: "new", bind: "127.0.0.1", certificate_ref: "configured" };
  const proposal = { ...configuration, listeners: [quic, tls] };
  const calls = [];
  globalThis.fetch = async (_url, options) => {
    calls.push(options);
    const saved = options.method === "PUT";
    const config = saved ? { ...proposal, revision: 8 } : configuration;
    return new Response(JSON.stringify({ version: 1, mode: "LAB_ONLY", organization_id: "org-lab", revision: config.revision, listeners: [], configuration: config }), { status: 200 });
  };
  const api = new ListenerRequests("csrf", "org-lab");
  const observed = await api.status();
  assert.deepEqual(observed.configuration, configuration);
  await api.save(proposal, "ajout TLS");
  assert.deepEqual(JSON.parse(calls[1].body).configuration, proposal);
  assert.deepEqual(proposal.listeners[0], quic);
});
