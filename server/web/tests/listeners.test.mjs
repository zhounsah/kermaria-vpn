import test from "node:test";
import assert from "node:assert/strict";
import { ListenerRequests, newListenerDraft, parseListenerConfig } from "../src/listenerApi.ts";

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
