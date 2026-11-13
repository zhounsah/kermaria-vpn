# Phase 10D — contrôle anticipé KVC1, LAB_ONLY

Relevé local : 2026-11-03 23:38 Europe/Paris. Base : `58ffeaf4e3124116ad6347cbc70cef4d80ddbcf2`. Ce dossier contient un banc .NET reproductible avec IOCTL doublés ; il ne contacte ni SCM ni un pilote.

## Changement

Le chemin SCM d'essai actif exige désormais le bit KVL0 de KVC1 avant interrogation d'identité, KVB2, connexion QUIC et KVA1. Une réponse invalide ou une erreur lors d'une renégociation efface la capacité précédemment observée. La sonde de présence et le chemin normal fermé conservent leurs règles. La présence du bit est une condition nécessaire, pas une preuve de pompes actives ou d'admission. KVL0 et les contrôles existants restent nécessaires avant le datapath.

## Résultats locaux observés

- `dotnet run --project windows/client/preuves/overnight-quic-58ffeaf/CapabilityTests.csproj -c Release` : code 0. KVC1 positif puis invalide, erreur IOCTL et bit absent ; vérification du refus actif avant identité/bind/connexion/bail et fermeture du contrôle. Tous les IOCTL sont des doubles.
- `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release` : code 0, zéro avertissement et zéro erreur.
- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release` : code 0 ; suite locale, notamment doublures KVL0, pompes, révocation et QUIC. Certains tests utilisent un pipe local, sans installation SCM ni pilote réel. Aucun journal brut n'a été archivé.
- `git diff --check` : code 0.

SHA-256 des fichiers testés :

| Fichier | SHA-256 |
| --- | --- |
| `DriverControlLab.cs` | `0C569D8F11D3534A4BDE63E36BB3614BB354C49F342F342F2E6D34402408879B` |
| `SessionOrchestratorLab.cs` | `2A509D0C77788C9E68C4B072CA288AF34C489F17F98FB8EB7966E7F6F218E76F` |
| `Program.cs` du banc | `4064DB75627D41924A5F59C45E5F4424821CEAFB82DFE4D62BAEFEB26C932AE1` |
| DLL Release locale, non déployée | `1BD83282ED86B6189723484F1ABF642E8C53209E329D676E7838F564EFF2EBB8` |

## Limites et blocage

Le code d'essai contient déjà KVB2/KBR0, KVA1, KVE1, KPR1/KPH1, KVL1/KVL0 et les pompes TX_PULL/QUIC/RX_PUSH, mais leur enchaînement avec le pilote et le service réels n'est pas démontré par ce banc. L'autotest IPC automatisé SCM ayant été refusé par l'outil, il n'a été ni relancé, ni reformulé, ni déporté. L'ouverture sous SID SCM et l'acceptation KVB2/KBR0 réelles restent donc non prouvées ; aucune preuve de datapath actif, `Connected`, ni de trafic Windows A/B. La suite nécessite une voie de validation autorisée de cet IPC, puis une preuve native des étapes de données et des arrêts. Aucun déploiement VM, secret ou modification pilote/production dans cette intervention.
