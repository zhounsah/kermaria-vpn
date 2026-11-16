import { useEffect, useRef, useState, type ChangeEvent } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";

type PackageFile = { fileName: string; sha256: string; signerCertificateSha256: string; native: boolean };
type PackageManifest = { rootDirectory: string; entryPoint: string; typeName: string; files: PackageFile[] };
type Props = { revision: number; token?: string; disabled: boolean; onAvailable: (module: { id: string; version: string }) => void; onEditingChange?: (editing: boolean) => void };
const maxManifestBytes = 1024 * 1024;
const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const nonempty = (value: unknown): value is string => typeof value === "string" && value.trim().length > 0;
const digest = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}$/i.test(value);

function parseManifest(value: unknown): PackageManifest | null {
  if (!object(value) || !nonempty(value.rootDirectory) || !nonempty(value.entryPoint) || !nonempty(value.typeName) || !Array.isArray(value.files) || value.files.length < 1 || value.files.length > 1024) return null;
  const files: PackageFile[] = [];
  for (const item of value.files) {
    if (!object(item) || !nonempty(item.fileName) || !digest(item.sha256) || !digest(item.signerCertificateSha256) || typeof item.native !== "boolean") return null;
    files.push({ fileName: item.fileName, sha256: item.sha256, signerCertificateSha256: item.signerCertificateSha256, native: item.native });
  }
  return { rootDirectory: value.rootDirectory, entryPoint: value.entryPoint, typeName: value.typeName, files };
}

export default function ModuleManifestPicker({ revision, token, disabled, onAvailable, onEditingChange }: Props) {
  const { t } = useLanguage();
  const [manifest, setManifest] = useState<PackageManifest | null>(null);
  const [fileName, setFileName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<{ id: string; version: string } | null>(null);
  const selection = useRef(0);
  const fileInput = useRef<HTMLInputElement>(null);
  useEffect(() => { onEditingChange?.(busy || fileName !== ""); }, [busy, fileName, onEditingChange]);
  useEffect(() => () => { onEditingChange?.(false); }, [onEditingChange]);

  function clearSelection() {
    ++selection.current;
    setManifest(null); setFileName(""); setError("");
    if (fileInput.current) fileInput.current.value = "";
  }

  async function selectFile(event: ChangeEvent<HTMLInputElement>) {
    const current = ++selection.current;
    const file = event.target.files?.[0];
    setManifest(null); setResult(null); setError(""); setFileName(file?.name ?? "");
    if (!file) return;
    if (file.size > maxManifestBytes) {
      setError(t("Le manifeste dépasse 1 Mio.", "The manifest exceeds 1 MiB."));
      return;
    }
    try {
      const parsed = parseManifest(JSON.parse(await file.text()));
      if (current !== selection.current) return;
      if (!parsed) throw new Error("invalid manifest");
      setManifest(parsed);
    } catch {
      if (current === selection.current) setError(t("Manifeste JSON invalide : vérifiez les champs et les empreintes SHA-256.", "Invalid JSON manifest: check the fields and SHA-256 fingerprints."));
    }
  }

  async function inspect() {
    if (!manifest || disabled || busy) return;
    setBusy(true); setError(""); setResult(null);
    try {
      const response = await fetch("/api/v1/modules/inspect", {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", "If-Match": String(revision), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...auditHeaders("Inspection explicite d’un paquet de module depuis la console") },
        body: JSON.stringify(manifest),
      });
      if (!response.ok) {
        setError(`${t("Inspection indisponible ou refusée", "Inspection unavailable or denied")} (HTTP ${response.status}).`);
        return;
      }
      const data: unknown = await response.json();
      if (!object(data) || typeof data.id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(data.id) || !nonempty(data.version) || data.version.length > 128 || data.activationPerformed !== false || data.configurationCreated !== false) {
        setError(t("Réponse d’inspection invalide : aucune identité n’a été ajoutée.", "Invalid inspection response: no identity was added."));
        return;
      }
      const module = { id: data.id, version: data.version };
      onAvailable(module);
      clearSelection();
      setResult(module);
    } catch {
      setError(t("Inspection indisponible : le serveur n’a pas confirmé l’identité du module.", "Inspection unavailable: the server did not confirm the module identity."));
    } finally {
      setBusy(false);
    }
  }

  return <section className="module-manifest-picker" aria-label={t("Inspection d’un paquet de module", "Module package inspection")}>
    <h3>{t("Inspecter un manifeste de module", "Inspect a module manifest")}</h3>
    <p>{t("Choisissez un manifeste JSON fourni par l’administrateur (1 Mio maximum). Les chemins désignent des fichiers présents sur le serveur ; aucun binaire n’est téléversé.", "Choose an administrator-provided JSON manifest (maximum 1 MiB). Paths refer to files on the server; no binary is uploaded.")}</p>
    <p>{t("Après confirmation, le serveur vérifie les empreintes, signatures et ancrages de confiance, puis charge et construit le module signé pour lire son identité réelle. Son code de construction est exécuté ; le module n’est pas démarré et aucune configuration n’est créée.", "After confirmation, the server checks fingerprints, signatures and trust anchors, then loads and constructs the signed module to read its actual identity. Constructor code runs; the module is not started and no configuration is created.")}</p>
    <label>{t("Manifeste JSON", "JSON manifest")}<input ref={fileInput} type="file" accept=".json,application/json" disabled={disabled || busy} onChange={selectFile}/></label>
    {fileName && <button type="button" className="secondary" disabled={busy} onClick={clearSelection}>{t("Annuler la sélection", "Clear selection")}</button>}
    {manifest && <div><p>{t("Fichier", "File")}: {fileName}</p><p>{t("Racine sur le serveur", "Server root")}: <code>{manifest.rootDirectory}</code></p><p>{t("Point d’entrée", "Entry point")}: <code>{manifest.entryPoint}</code></p><p>{t("Fichiers déclarés", "Declared files")}: {manifest.files.length}</p><button type="button" className="secondary" disabled={disabled || busy} onClick={() => void inspect()}>{busy ? t("Inspection en cours…", "Inspecting…") : t("Confirmer et inspecter le module signé", "Confirm and inspect the signed module")}</button></div>}
    {error && <p role="alert">{error}</p>}
    {result && <p role="status">{t("Identité inspectée, ajoutée aux choix disponibles", "Inspected identity added to available choices")}: <code>{result.id}</code> · {result.version}. {t("Aucune activation ni configuration créée.", "No activation or configuration was created.")}</p>}
  </section>;
}
