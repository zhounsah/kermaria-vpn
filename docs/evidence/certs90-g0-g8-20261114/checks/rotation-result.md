# Rotation de certificat managed — 14 novembre 2026

Statut : code préparé, test HTTP local sur fixtures réussi, raccordement réel et recette native non exécutés. Aucun certificat ni clé de VM n'a été manipulé. Aucun commit.

`PUT /api/v1/managed-adapters/{client}/certificate`, corps JSON snake_case : `enrollment_id` (GUID managed actuel), `certificate_request_id` (GUID de la nouvelle demande déjà approuvée par UpdateEnrollments), `expected_current_pin` (SHA-256 hex minuscule du binding managed actuel), `certificate_der_base64` (certificat public DER, jamais clé privée), `expires_at` (UTC, au plus NotAfter certificat et approbation). Le résultat retourne `enrollment` avec `generation` incrémentée, `certificate_sha256` et `expires_at` ; CAS périmé ou ancien enrollment : 409. La taille limite globale Kestrel existante de 8192 octets s'applique aussi.

L'opération exige LAB_ONLY, rôle admin, politique AD CS configurée, identité SAN DNS exacte/modèle/EKU, approbation actuelle du certificat et de sa clé pour la même organisation et machine, validité, validation chaîne et CRL fraîche via callback, puis audit intent avant écriture atomique sous verrou. Le journal managed, son scope, ses opérations et ses révisions sont conservés ; la génération du binding augmente et le canal ancien se ferme lors de sa prochaine vérification. La révision de configuration est inchangée. La génération est persistée dans le binding protégé par ACL existant : elle ne constitue pas à elle seule un ancrage anti-retour-arrière indépendant face à une restauration privilégiée de fichiers.

La route retourne 503 tant que le callback n'est pas injecté. Intégration à coordonner dans `ControlApi.Build` / `Program.cs`, non modifié par ce lot : au `ManagedAdapterAdminEndpoints.Map`, transmettre en sixième argument une fonction construite uniquement si `machine.FreshCrlEnabled` et mode LAB_ONLY, par exemple :

```csharp
async (certificate, token) => {
    if (!machine.ValidateUpdateEnrollmentCertificate(certificate)) return false;
    await machine.VerifyFreshEnrollmentCrlAsync(certificate, token);
    return true;
}
```

La fonction doit être nulle si le vérificateur CRL fraîche n'est pas configuré ; ne pas remplacer par un validateur permissif. `MachineEndpoint` est celui déjà chargé, avec sa CA épinglée, et doit rester vivant pendant l'appel. Les exceptions CRL restent des refus/indisponibilités ; aucun `NoCheck`. L'approbation du nouveau certificat doit préexister dans le store ; ce dernier n'autorise qu'une identité approuvée par machine à la fois, donc le remplacement préalable relève du circuit normal audité et non d'une édition de journal.

Preuve : `dotnet run --project server/control-api/ManagedRotation.Tests/ManagedRotation.Tests.csproj -c Release` ; sortie `rotation-tests.txt`, code 0. Le serveur HTTP est local ; l'autorité de chaîne/CRL et la protection ACL du stockage sont des doubles. Cas : rôle auditeur, mauvais SAN/EKU, expiration excessive, refus simulé de chaîne/CRL, approbation absente, CAS et enrollment erronés, succès, ancien pin refusé, scope/génération, révision 10 et opération pending conservées, rejet d'une configuration rev9. Aucune validation réelle de mauvaise CA ni de CRL native n'est revendiquée. La compilation Release de l'API avec `-warnaserror` a réussi ; le déploiement et le test du certificat AD CS réel restent à réaliser par le responsable après raccordement.
