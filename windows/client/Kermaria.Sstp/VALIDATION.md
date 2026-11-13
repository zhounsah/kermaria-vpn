# Validation locale — 6 novembre 2026

**Tranche consultative compilée/testée ; dialer SSTP non développé, lancement
désactivé. Aucun `Connected`, aucune session ou route VPN démontrés.**

Worktree : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-sstp-ras-client`.
Branche : `codex/s12-sstp-ras-client` ; base vérifiée :
`57b2bed44c95161ccca62f44a7df27211c16977c`. Worktree initial propre.
Hôte Windows 11 Entreprise, version OS `10.0.26300`, build `26300` ; SDK .NET
`10.0.403`, exécution x64. Pas de VM ni de serveur RRAS/SSTP interrogé.

## Commandes finales et résultats

Toutes les commandes sont exécutées depuis la racine de ce worktree.

| Commande exacte | Résultat observé |
| --- | --- |
| `dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Debug` | Code 0 ; bibliothèque et banc x64 compilés ; 0 avertissement, 0 erreur. |
| `dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release` | Code 0 ; bibliothèque et banc x64 compilés ; 0 avertissement, 0 erreur. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --fixtures` | Code 0 ; 17 cas réussis. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --native` | Code 0 ; 8 cas réussis. |

Les cas sont nommés et explicités dans
[`Kermaria.Sstp.Tests/Program.cs`](../Kermaria.Sstp.Tests/Program.cs). Le mode
fixtures vérifie les refus de politique et de données fabriquées, l'annulation
avant E/S, le masquage et l'absence d'imports pouvant lancer/arrêter un dial ou
lire des identifiants. Il ne valide aucune session Windows.

## Observations réellement natives

Les appels suivants ont effectivement traversé les bindings et les DLL Windows :

| Observation | Sortie exacte / assertion |
| --- | --- |
| `RasGetEntryPropertiesW`, entrée vide d'un PBK synthétique vide | `defaults_error=none; entry_bytes=6724` ; les valeurs par défaut ont été lues, et refusées par la politique de la fixture SSTP. |
| Même API, nom `LAB_ONLY-absent` | `missing_entry_error=623` (`ERROR_CANNOT_FIND_PHONEBOOK_ENTRY`). |
| `RasGetConnectStatusW`, handle nul et taille de structure initialisée | `null_status_error=6` (`ERROR_INVALID_HANDLE`). |
| `RasGetProjectionInfoEx`, handle nul, version `RASAPIVERSION_601` | `null_projection_error=6`. |
| Fichier de test à DACL protégée | Pin et ACL acceptés par la tranche ; tentative d'ouverture en écriture et renommage refusés par le partage Windows. |
| Mauvaise empreinte | `SecurityException` interne, refus attendu. |
| Inspecteur complet sur fichier protégé sans l'entrée demandée | `NativeUnavailable`, code `623`, lancement désactivé. |
| DACL de fichier de test avec lecture accordée à Everyone | `ProvenanceRejected`, lancement désactivé. |

Le fichier synthétique ne contient aucune entrée SSTP : sa lecture native prouve
le comportement de défaut/erreur de RAS sur cet hôte, **pas** la validité d'un PBK
SSTP préexistant approuvé. Les propriétés SSTP positives sont testées uniquement
avec `RASENTRYW` fabriqué. Le comportement sur handles nuls ne prouve ni les états
d'une connexion vivante, ni sa projection, ni la fin de son teardown.
Les tests Win32 passent par du C# et des bindings Microsoft générés ; aucune
comparaison ABI indépendante avec un programme C/SDK n'a été effectuée.

Le banc crée uniquement son dossier aléatoire sous
`windows/client/Kermaria.Sstp.Tests/artifacts`, y écrit un fichier vide de profils,
modifie l'ACL de ce seul fichier puis le supprime. Aucun PBK utilisateur/système,
profil VPN existant, secret ou infrastructure n'est modifié. Les artefacts de
build ne sont pas versionnés. Aucun secret ni chemin de profil n'est affiché.

## État fonctionnel et limites

- **Compilé :** bibliothèque et banc Windows x64, Debug et Release.
- **Testé par fixtures :** règles de sélection SSTP et refus conservateurs.
- **Testé nativement :** API RAS de lecture en défaut/erreur, ACL et verrou de fichier.
- **Prototype consultatif :** inspection d'un PBK/une entrée explicitement fournis ;
  un résultat positif ne donne aucune autorisation, et aucun positif sur une entrée
  SSTP réelle n'a été exécuté.
- **Non développé/non qualifié :** autorité DEV indépendante, provenance atomique
  des parents/PBK/EAP, identité et certificats, `RasDial` asynchrone, annulation de
  dial, propriété exclusive/référencée, `RasHangUp` et attente de destruction,
  collecte de statut/projection/routes/session corrélée, trafic et nettoyage réels.
  Voir les [blocages du module](README.md#blocages-avant-un-véritable-dialer).

Aucun accès Hyper-V n'a été tenté après le refus signalé ; aucun contournement,
changement HOME.BZH, réemploi/déplacement de procédure CA refusée ou campagne
phase 10E. Aucun changement du client existant ou des statuts de sprint partagés.
