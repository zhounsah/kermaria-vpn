const text = (id, value) => { document.getElementById(id).textContent = String(value); };

async function read(url) {
  const response = await fetch(url, { cache: "no-store", credentials: "same-origin" });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

async function refresh() {
  text("message", "Lecture de l’état authentifié…");
  try {
    const [health, capabilities, audit] = await Promise.all([
      read("/api/v1/health"), read("/api/v1/capabilities"), read("/api/v1/audit")
    ]);
    if (health.mode !== "PROD_STANDBY" || capabilities.mode !== "PROD_STANDBY" || audit.mode !== "PROD_STANDBY")
      throw new Error("Réponse de mode inattendue");
    text("api-state", health.apiState);
    text("vpn-state", health.vpnState);
    text("providers-state", health.providerActivation);
    text("routing-state", health.routing);
    text("machine-state", health.machineEndpoint);
    text("rights", `${capabilities.role} · ${capabilities.permissions.join(", ")}`);
    text("audit", `${audit.entries.length} événement(s) récent(s)`);
    document.getElementById("status").hidden = false;
    text("message", "État confirmé par l’API locale.");
  } catch (error) {
    text("message", `Lecture impossible : ${error.message}`);
    document.getElementById("status").hidden = true;
  }
}

document.getElementById("refresh").addEventListener("click", refresh);
refresh();
