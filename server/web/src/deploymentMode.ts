export type DeploymentMode = "LAB_ONLY" | "PREPRODUCTION_CANDIDATE";

export function isDeploymentMode(value: unknown): value is DeploymentMode {
  return value === "LAB_ONLY" || value === "PREPRODUCTION_CANDIDATE";
}
