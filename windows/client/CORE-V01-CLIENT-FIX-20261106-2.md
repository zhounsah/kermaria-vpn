# Core V0.1 — correctif du port virtuel IPC, 6 novembre 2026

Base : `676836a17e093d2bed3311a8ba6d94baf30aa68e`. Branche isolée :
`codex/core-v01-client-fix-20261106-2`. Périmètre : `windows/client/**`.

## Blocage reproduit et correction

Le champ `Settings.PORT` du manifeste est l'identifiant de port virtuel du hub,
distinct de `REMOTE_PORT`, port UDP du relais. `LabServiceSettings.Read` lit le
premier comme un `uint` non nul ; `AuthorizedSessionProfileLab.Port`, le champ
KVP3 et `PilotPublicProfile.port` conservent ces 32 bits. Le parseur commun à WPF
et à la CLI utilisait pourtant `TryGetInt32`, une borne de 65535 et un modèle
`int`. Une réponse `list` du contrôleur avec un port virtuel 65536 était donc
refusée par le client avec `InvalidDataException: Invalid profile`, empêchant
l'utilisateur de sélectionner ce profil. Les ports virtuels 1/2 historiques
n'étaient pas affectés.

`PilotProfile.Port` et le parseur utilisent maintenant un `uint` non nul.
Le format JSON reste un nombre et `REMOTE_PORT` garde sa validation `ushort`.
Les contrôles d'identité du serveur IPC, mTLS, chaîne, révocation et admission
structurée sont inchangés. Les binaires WPF et CLI doivent être reconstruits
ensemble pour utiliser le modèle corrigé.

## Vérification locale

Le nouveau test de contrat relie le vrai parseur partagé WPF/CLI à l'assembly
de tests de l'agent. Il utilise le lecteur de paramètres employé par le manifeste
v2, sérialise la réponse réelle du contrôleur et la fait lire au client.
L'inventaire, la disponibilité et les identités restent des données de test
`LAB_ONLY` ; aucun service, certificat ou miniport n'est provisionné.

- Avant correction du parseur : le nouveau test échoue sur la troisième valeur,
  65536, avec `InvalidDataException: Invalid profile`.
- Après correction : 1, 65535, 65536, 2147483647, 2147483648 et 4294967295 sont
  conservés exactement ; 36 cas négatifs refusent zéro, négatif, dépassement,
  fraction, chaîne et null. Les six profils indisponibles restent refusés à la
  connexion, sans session et sans `Connected`.
- Les tests existants de l'agent refusent toujours l'ACK textuel et l'admission
  expirée ; leur admission positive est un double, sans preuve native.
- Tests ciblés WPF/IPC : modèles de vue, intégration du shell, parseur de
  réponses et refus d'un faux serveur de pipe local passent.
- Builds Release agent, WPF, CLI et projets de tests : réussite avec SDK
  .NET 10.0.403, zéro avertissement et zéro erreur aux builds finaux.

Commandes depuis la racine du worktree, à exécuter séquentiellement :

```powershell
dotnet run --project windows/client/Kermaria.Agent.Tests -c Release
dotnet run --project windows/client/Kermaria.Client.Tests -c Release -- --core-v01-pilot-ui
dotnet build windows/client/Kermaria.Agent -c Release
dotnet build windows/client/Kermaria.Client -c Release
dotnet build windows/client/Kermaria.PilotCli.Lab -c Release
```

La suite historique `Kermaria.Agent/Test-PilotService-LAB.ps1`, exécutée avant
correction du code produit, échoue à `PilotServiceTests.cs` sur « ACK non
observé » : elle attend encore `Connected` après un texte diagnostique alors
que le contrôleur exige une admission structurée. Cette suite n'est pas annoncée
PASS et la garde produit n'a pas été relâchée. Un premier build WPF concurrent
avec celui de ses tests a également échoué sur un fichier généré ; les builds
séquentiels finaux passent.

## Limites

Correctif compilé et testé localement, sans lancement WPF interactif, cycle SCM,
vrai pipe LocalSystem, import de manifeste machine, enrôlement CNG machine,
émission de CA, session QUIC ou trafic NDIS. Aucun accès VM ni changement de
production. Le correctif lève ce refus de parsing ; il ne prouve pas la
disponibilité native de Core V0.1 et ne lève aucun autre prérequis PKI/NDIS.
