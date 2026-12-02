# Banc Windows SSL-VPN P0 — 2 décembre 2026

## Banc permanent

Les trois VM V213 existantes sont conservées. Les fichiers d’accès des trois rôles étaient absents de l’emplacement documenté, d’où la création d’un banc dédié sur SRV-01. Le prévol a relevé 96 processeurs logiques, 79,46 Gio de RAM libre et 4 014,93 Gio libres sur le volume F:. Les trois VHDX système dynamiques de 80 Gio sont sous `F:\KermariaVPN\VM\SSL-P0`. La provision fixe cumule 14 Gio et 6 vCPU.

| Rôle | VM Hyper-V | OS lu dans l’invité | RAM | UUID de la VM | UUID du checkpoint `SSL-P0-WINDOWS-CLEAN` |
|---|---|---|---|---|---|
| Serveur | `KVP-SSL-P0-SERVER` | Windows Server 2025 Standard 26100 | 4 Gio | `fde67366-90b7-412e-a5ed-c056b5071df2` | `02ed459c-2270-422f-8aaf-92bd42c211da` |
| Client | `KVP-SSL-P0-CLIENT` | Windows 11 Professionnel 26200 | 6 Gio | `6ea7a841-899e-4635-be76-39f0795ee371` | `4858e2a2-114b-4777-8b4a-76c7fd1798a4` |
| Trafic | `KVP-SSL-P0-PEER` | Windows Server 2025 Standard 26100 | 4 Gio | `af6eee36-b2de-4ea6-a02c-b0b7497f7280` | `968fe374-9004-4f88-a6a8-e20c2dfaaa37` |

Les empreintes des ISO autorisés ont été vérifiées avant application, Windows Server 2025 index 2 en installation de bureau et Windows 11 25H2 index 5. Les trois invités ont confirmé `IMAGE_STATE_COMPLETE`, le groupe de travail, Secure Boot et le TPM, ainsi que l’absence du produit au checkpoint. HVCI a été relevé inactif sur les images installées. L’activation Windows Server a été reportée via l’option native de première mise en service.

Deux commutateurs privés séparent le transport et le LAN cible. Aucune route IPv4 par défaut ni routage IPv4 de référence.

| Commutateur privé | Membres | Adresses de recette |
|---|---|---|
| `KVP-SSL-P0-TRANSPORT` · `36845542-86df-429a-bedf-792474872bfa` | Serveur et client | `192.0.2.1/24` et `192.0.2.2/24` |
| `KVP-SSL-P0-LAN` · `03978b61-ee8f-4785-9566-8b31a4205fbe` | Serveur et pair de trafic | `198.51.100.1/24` et `198.51.100.2/24` |

Avant tunnel, les sondes ICMP serveur → pair et client → adresse de transport du serveur ont répondu. Le client n’atteint pas directement l’adresse du pair. Cette preuve porte sur la séparation des segments Hyper-V.

## Exploitation et reprise

`lab/ssl-vpn-p0` contient les scripts de provisionnement, l’accès invité et les routines P0. `Invoke-P0Guest.ps1` utilise WinRM vers SRV-01 puis PowerShell Direct par GUID de VM, vérifie le réseau privé et confirme le nom Windows et le jeton administrateur. Les identifiants sont propres au rôle, chiffrés par DPAPI utilisateur dans `%LOCALAPPDATA%\KermariaQualification-SSL-P0` avec une ACL protégée. Seule l’identité Windows qui a créé ce coffre peut rouvrir ses fichiers depuis le poste opérateur. Les réponses d’installation Windows ont été retirées de chaque invité avant son checkpoint. Une identité supplémentaire dédiée a servi à la session graphique du serveur.

Les reçus d’exécution sont dans `.codex/builds/ssl-p0-20261202-evidence`. Pour reprendre les opérations non destructives depuis la racine du dépôt, utiliser le dossier de reçus existant.

```powershell
$evidence = '.codex/builds/ssl-p0-20261202-evidence'
.\lab\ssl-vpn-p0\Invoke-P0Guest.ps1 -Role Server -EvidenceDirectory $evidence -ScriptBlock {
    Get-Service -Name 'KermariaVpn*'
}
.\lab\ssl-vpn-p0\Test-P0LanIsolation.ps1 -EvidenceDirectory $evidence
```

Le checkpoint `SSL-P0-WINDOWS-CLEAN` représente le système avant produit, pilote, CRL de signature et PKI du banc. Toute restauration demande de réappliquer explicitement ces données. Quand des politiques signées ou des CRL de génération supérieure sont émises, préserver les journaux et examiner la cohérence du retour arrière avant d’utiliser un ancien état.

## Premières preuves natives

Les deux paquets internes sont les versions demandées. Leur signature Authenticode a été relue dans les invités après vérification des empreintes. L’installation native a retourné `0` pour le serveur 1.0.49 et le client 1.0.14. Le serveur vierge présentait son service de gestion arrêté à la sortie du MSI. Le client, installé avec l’option d’autorisation de l’opérateur Windows, a confirmé via `Kermaria.ServiceHost.exe --inspect-empty-client` zéro profil, état `Idle` et refus d’une connexion sans profil connu.

Windows 11 détecte TAP-Windows6 9.27.0.0 signé, `oem1.inf`, après sélection de la seule famille `Drivers,Drivers.TAPWindows6` du MSI éditeur. Aucun service OpenVPN n’a été observé. La DLL Wintun du client a une signature Windows valide. Les deux vérifications relèvent des dépendances natives.

Le [mode simple](client-vierge.jpg) a été ouvert depuis le MSI 1.0.14 installé sur la VM Windows 11, sous le jeton limité du compte de recette explicitement autorisé. L’interface affichait l’état réel `Déconnecté`, une liste vide et le bouton ON inactif.

Le pair relève les services Windows DHCP et DNS actifs. Son étendue va de `198.51.100.100` à `198.51.100.149`, sans passerelle fournie. `Resolve-DnsName peer.ssl-p0.test` auprès de ce serveur a rendu `198.51.100.2`. La remise de DHCP et DNS à travers le VPN reste une mesure distincte.

Le serveur héberge une PKI de recette avec clé CNG non exportable et certificat `vpn.ssl-p0.test`. La CRL HTTP renvoie `200` depuis le client sur `192.0.2.1:8085/p0.crl`. Le SHA-256 du téléchargement correspond au fichier servi. Cette PKI est distincte de la chaîne de signature des MSI et binaires.

L’assistant WPF signé du serveur a créé l’accès d’administration et lancé la console sur la boucle locale TCP 19149. Une authentification de la console avec ce compte a permis de relire la révision 1 avec le hub `ssl-p0-hub`, puis de créer le compte Password de recette et de relire le VLAN 61. La première observation du compte a donné `pending / engine_policy_unavailable` pour l’application des droits.

La première préparation du moteur a reçu HTTP `409 initial_protection_unavailable`. Sur le binaire installé, la chaîne de signature interne en mode `Online`, `ExcludeRoot`, EKU signature de code et sans dérogation, a donné `RevocationStatusUnknown` et `OfflineRevocation`. Le CDP du signataire est LDAP et aucun vSwitch privé du banc n’y donne accès. Les listes de révocation publiques de base et delta ont été lues au point de distribution publié par le certificat, copiées avec contrôle SHA-256 et importées dans le magasin machine CA du seul serveur de recette. Le même contrôle en mode `Online` a ensuite réussi, sans erreur de chaîne.

Le replay de la préparation et de l’installation 1.0.49 a donné `Running` et `engineVerified: true`, écoute `192.0.2.1:443`. La révision initiale 1 est observée par l’API du hub. La CRL delta de signature importée indique une échéance le 14 décembre 2026, la base le 14 février 2027. Une reprise du banc après échéance requiert la synchronisation des listes publiques actuelles du signataire. La CRL HTTP du certificat VPN suit sa propre durée.

## Reprise des droits Password

La revue puis la confirmation ont publié la révision 2 pour le compte L2 et le VLAN 61. La lecture effectif moteur sur la 1.0.49 reste `pending / signed_rights_differ`, révision 1. Le reçu `confirmed-rights-application.json` vise la révision 2 et reste lié à la politique revue.

Le journal de la console rapporte `JsonException` dans le service de reprise. Le modèle `ConfirmedRightsApplication` déclarait `CustodianPin` nullable avec un argument obligatoire. L’écriture omet les valeurs nulles et la lecture exige les arguments obligatoires. Le commit `9aa3a685` rend facultatif le seul pin de dépositaire. Les autres paramètres requis et le rejet d’un pin malformé sont couverts par six contrôles. Le test ciblé reproduit l’exception avant modification et réussit après.

```powershell
dotnet run --project server/control-api/CommercialPolicyAuthoring.Tests -c Release -- --confirmed-rights-receipt
```

Le correctif serveur 1.0.50 a été produit via la filière de signature interne. L’extraction WiX a recoupé les 2 394 fichiers, dont 2 392 entrées du manifeste. La signature Authenticode et le CMS détaché ont été vérifiés. SHA-256 du MSI `A0299C145136945F58C1AB9C0D7FA42CBA8D2F4C65D2DDABAB5E7EBA3171A641`. [Provenance](../../../Releases/Serveur/1.0.50/Recette-interne/Kermaria-VPN-Server-1.0.50-x64.msi.provenance.json)

La mise à niveau native sur le seul serveur P0 a retourné `1603`. Le journal MSI identifie l’erreur `1722` et le code d’action `1` à `BindInstalledServerEnginePackage`. Dans le code, le rattachement hors ligne appelle `EnsureNoPendingPolicyTransition`, qui refuse une transaction de droits en attente et dont le code est `indexed_policy_change_pending`. Le journal MSI n’affiche que le code de l’action, sans le détail interne du processus. Le rollback a conservé la version 1.0.49, les services de gestion et moteur `Running` et le reçu de révision 2. Son SHA-256 est resté identique avant et après l’essai, `F5148B3A423AE331169BA473A21B985AB357A841463DDD0F26D1C2761BAF059A`. L’installation 1.0.50 et la reprise native restent bloquées sur cet état.

Le scénario L2 prévoit l’observation des droits, le pont access du VLAN 61 sur la carte LAN dédiée, la correspondance de MAC entre le TAP et le profil, puis les flux client ↔ pair. Pour L3, l’export demande une interface de routeur et un voisin dans un `/30` RFC 1918. Le parcours standard repéré sélectionne une interface existante. La création de cette interface dans la politique déjà servie et la sortie vers le LAN restent à établir avant un verdict L3.

| Étape demandée | Verdict observé |
|---|---|
| 1. Installation vierge | PASS, deux MSI exacts après les checkpoints |
| 2. Assistant serveur | PASS, ouverture locale, compte d’administration et démarrage moteur après apport des CRL de signature |
| 3. Hub et utilisateur Password | PASS pour les objets enregistrés, BLOCKED pour l’application des droits de la révision 2 |
| 4. Import du profil | BLOCKED, préalable de droits moteur |
| 5. Connexion en mode simple | Mode simple vierge et état déconnecté observés, connexion BLOCKED |
| 6. Trafic L2 puis L3 | NOT RUN sur le tunnel, réseau de référence vérifié |
| 7. Révocation active et reconnexion | NOT RUN |
| 8. Déconnexion et restauration réseau | NOT RUN |

Au dernier relevé Hyper-V, les trois anciennes VM V213 étaient toujours présentes et arrêtées. Les trois VM P0 et leurs checkpoints étaient présents. SRV-01 avait 64,10 Gio de RAM libre et 3 951,56 Gio libres sur F:.

La prochaine décision porte sur le traitement autorisé d’un reçu local en attente pendant une mise à niveau. Le mécanisme doit conserver le document signé, le reçu, sa révision et les protections anti-rejeu, et vérifier la continuité avec le moteur après rattachement. Le banc est conservé dans son état de reproduction. [Observations horodatées](observations.json)

Le tableau SRV-09 a été actualisé avec le bilan P0 et les deux sources du référentiel. Le conteneur a servi les trois empreintes attendues. Depuis le poste de développement, la réponse HTTP du tableau sur le port 18088 avait le SHA-256 `04E317DB40C8188B59683488F8CF039BCB254E96A1968293E3783620102F0C0F`. La copie précédente est conservée sur SRV-09.

[Parcours serveur](../../../lab/ssl-vpn-p0/PARCOURS_SERVEUR.md) · [PKI et renouvellement de recette](../../../lab/ssl-vpn-p0/PKI_RECETTE.md)
