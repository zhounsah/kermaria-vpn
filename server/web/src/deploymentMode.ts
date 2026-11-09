export type DeploymentMode = "LAB_ONLY" | "PREPRODUCTION_CANDIDATE";

export function isDeploymentMode(value: unknown): value is DeploymentMode {
  return value === "LAB_ONLY" || value === "PREPRODUCTION_CANDIDATE";
}

export type DeploymentInfo = { schema: 1; mode: DeploymentMode; windowsAuthentication: boolean };
export async function loadDeploymentInfo(): Promise<DeploymentInfo> {
  const response = await fetch("/deployment.json", { cache: "no-store" });
  if (!response.ok) throw new Error("unavailable");
  const value = await response.json() as Partial<DeploymentInfo>;
  if (value.schema !== 1 || !isDeploymentMode(value.mode) || typeof value.windowsAuthentication !== "boolean") throw new Error("unexpected");
  return value as DeploymentInfo;
}
export function deploymentLabel(mode: DeploymentMode | undefined, language: "fr" | "en"): string {
  if (mode === "LAB_ONLY") return language === "fr" ? "Laboratoire" : "Laboratory";
  if (mode === "PREPRODUCTION_CANDIDATE") return "Kermaria VPN";
  return language === "fr" ? "Mode indisponible" : "Mode unavailable";
}

export function deploymentSubtitle(mode: DeploymentMode | undefined, language: "fr" | "en"): string {
  if (mode === "LAB_ONLY") return language === "fr" ? "Supervision et configuration de Kermaria VPN en laboratoire." : "Monitor and configure Kermaria VPN in a laboratory.";
  return language === "fr" ? "Administration de Kermaria VPN." : "Kermaria VPN administration.";
}
