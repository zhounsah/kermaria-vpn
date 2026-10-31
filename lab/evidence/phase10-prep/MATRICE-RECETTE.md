# Matrice de préparation et recette — LAB_ONLY

Cette matrice complète le README du dossier et la topologie de référence `docs/PHASE10-TOPOLOGIE-RECETTE-WINDOWS.md`. Les mesures de l'hôte sont ponctuelles ; les champs non renseignés ne sont pas une validation.

| Domaine | État observé ou à établir | Critère avant action |
|---|---|---|
| Hôte et droits | KERMARIA-SRV-01 accessible en lecture, jeton distant administrateur. | Confirmer l'hôte et l'autorisation de l'opération envisagée ; aucun droit technique ne remplace l'autorisation. |
| Capacité | RAM et stockage libres mesurés dans README ; CPU/I/O, réserve et concurrence avec charges existantes inconnus. | Définir et vérifier budget RAM, CPU, I/O et espace incluant checkpoints, puis actualiser les mesures. |
| Invités A et B | Non créés, UUID inconnus ; versions et droits d'utilisation Windows non établis. | Vérifier licence et activation applicables aux deux invités, nommer et identifier les seules cibles, prévoir VHDX distincts et stockage. |
| Serveur lab | Rôle et emplacement indéterminés. | Définir un serveur isolé ayant une interface sur chacun des deux nouveaux segments ; aucune VM existante n'est présumée disponible. |
| Contrôle réseau | Seul vSwitch privé existant réservé WDK ; aucun segment A/B de recette prouvé. | Deux vSwitch Private distincts, aucune carte reliée au LAN ni au vSwitch WDK ; documenter UUID, attaches, routes et absence de chemin direct A↔B. |
| Boot et sécurité | États des deux invités inexistants. | Secure Boot, vTPM et HVCI en place et observés ; aucune désactivation. |
| Paquet et signature | Révision 10A `51b504a` compilée Debug/Release sous WDK 26100 ; INF candidat valide avec InfVerif `/w /v`. SYS `NotSigned`, aucun CAT ; `MiniportInitializeEx` peut réussir avec MAC préprovisionnée, mais aucun essai d'initialisation PnP réel. | Prouver le provisionnement MAC avant premier démarrage, constituer un paquet cohérent, obtenir une signature acceptée avec Secure Boot/HVCI maintenus, qualifier les deux cibles, puis demander l'autorisation distincte d'installation. |
| Retour arrière | Description préparée ; identifiants et checkpoints inexistants. | Identifier précisément ressources, dépendances, chemins et restauration ; obtenir autorisations applicables avant mutation et ne jamais cibler par nom partiel. |
| Licence Windows | Droits pour deux invités et activation non vérifiés. | Vérification avant mise en service ; aucun droit déduit de l'ISO. |

## Séquence de recette à exécuter uniquement après création autorisée

1. Sur l'hôte, relever UUID des deux VM et des deux vSwitch, type Private, rattachements de toutes les cartes et disques. Contrôler que seul le serveur lab est présent sur les deux segments ; vérifier qu'il ne route ni ne bridge ces segments.
2. Dans chaque invité identifié, exécuter `inventaire-invite-lab.ps1`, archiver séparément la sortie horodatée en accès restreint : identité OS, interfaces, adresses, routes, voisins, Secure Boot et services de sécurité déclarés par Device Guard. Une valeur absente ou un avertissement reste inconnu. `SecurityServicesRunning` doit être interprété selon la documentation Microsoft ; le seul statut VBS ne prouve pas HVCI.
3. Vérifier absence de chemin direct par inventaire des attaches et des routes ; un ping direct négatif seul ne prouve pas l'isolation. Le script fourni n'émet aucun trafic. Les IP de contrôle et VPN restent à définir pour ce laboratoire.
4. Avant l'installation, archiver checkpoints cohérents, inventaires et paquet exact ; présenter UUID, empreintes, identifiants et rollback à l'utilisateur pour son accord d'installation distinct. Ne pas installer sur la VM WDK ou sur l'hôte.
5. Après accord uniquement, suivre la recette détaillée de la topologie de référence : deux instances par invité, puis ARP, ping bidirectionnel 3/3, TCP/UDP et captures, contrôle de refus et reprise. Conserver les preuves permettant d'exclure le chemin direct ; la présence de cartes ne prouve pas leur datapath.
6. Appliquer le rollback ciblé du README après la campagne, comparer les inventaires, et consigner toute restauration ou écart. Ne pas supprimer des ressources si leur identité ou leurs dépendances sont incertaines.

[Documentation Microsoft Device Guard](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity) : vérifier les états réellement retournés et la correspondance HVCI pour la version cible.
