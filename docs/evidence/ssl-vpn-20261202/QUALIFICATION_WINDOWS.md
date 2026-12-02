# Qualification Windows SSL-VPN et MSI serveur — 2 décembre 2026

## Périmètre et verdict

Prévol en lecture seule sur SRV-01 et inspection locale des fichiers. Aucun invité démarré, aucune installation, aucun trafic VPN ni capture WPF pendant ce relevé. **Qualification native actuelle BLOCKED** par la topologie du banc historique et l'accès invité non établi. **MSI 1.0.49, contrôle fichier PASS** pour le hash et Authenticode sur le poste de développement. Ces contrôles ne qualifient ni installation vierge ni SSL-VPN de bout en bout.

Dépôt `main`, HEAD relevé `48b4033de9b82e1abaf8a262217ab11bd8259bf7`. Des modifications préexistantes sont présentes dans le worktree et ont été conservées. Lecture Hyper-V locale sur RDC-07 refusée par la stratégie d'autorisation. Le prévol ci-dessous interroge directement l'hôte distinct SRV-01 avec le connecteur d'administration autorisé.

## Inventaire actuel du 2 décembre

Commande d'inventaire Hyper-V via le connecteur HOME.BZH sur `KERMARIA-SRV-01.home.bzh`, puis `Get-VM`, `Get-VMSwitch`, `Get-VMNetworkAdapter -All` et `Get-VMSnapshot` sur les ID relevés. Relevés à 10:33–10:34 UTC. Toutes les VM listées ci-dessous sont Off.

| VM | ID | Cartes et état du banc |
|---|---|---|
| KVP-MANAGED-CTRL-LAB | 0634154f-b832-42cd-8d81-d556349e5a4f | Speed8 et `vSwitch-VM`, ce dernier de type External |
| KVP-SPEED8-CLIENT-20261110 | d65dce9c-1f70-4285-b57d-f2cbeb847b72 | Une carte sur Speed8 |
| KVP-NATIVE-WIN-GW-20261110 | 453abdbd-cfe2-4d26-8db5-ba168b248606 | Une carte sur Speed8 |
| KVP-SPEED8-SERVER-20261110 | f4a2b1ce-d6e3-46c1-9318-7079afdd1765 | Une carte sur Speed8. Historiquement Linux, selon `lab/evidence/srv01-speed8-20261110/README.md` |
| KVP-V213-CLIENT-CLEAN-20261108 | f63fc396-0141-4d39-b064-9f852637a7c1 | Une carte sur le réseau privé V213 |
| KVP-V213-PEER-CLEAN-20261108 | 8d20670f-46b5-4164-9754-2a13cd67e28c | Une carte sur le réseau privé V213 |
| KVP-V213-SERVER-CLEAN-20261108 | 5e5f9cc6-3c44-47db-b4b4-80926b87e78d | Une carte sur le réseau privé V213 |

`KVP-SPEED8` est Private, ID `610823e6-33aa-49dd-9772-bb9251439b64`, avec les quatre membres Speed8 du tableau. La présence de la seconde carte externe du contrôleur et de deux membres supplémentaires invalide le prévol à deux membres et une carte par invité de `lab/first-qualification/Get-IsolatedBenchObservation.ps1`. Les VM étant arrêtées, aucune liaison active n'est déduite de leur seule configuration. Les checkpoints historiques des deux VM de recette G2 sont présents, sans vérification de restauration.

`vSwitch-KVP-RC2-UPDATE-PRIVATE`, ID `18123258-6829-46be-9190-b48b8639283c`, est Private et compte exactement les trois VM V213 du tableau. Le nom CLEAN ne prouve pas un état vierge. Le client a été utilisé pour des scénarios MSI selon `lab/services/Test-FiveServicesVm.ps1`, et le serveur apparaît dans `lab/evidence/softether-flex-20261110/etat-avant-nettoyage-20261110.json`. Aucun checkpoint actuel relevé sur ces trois VM. Le fichier d'accès invité historique `mission-v2-13/private/Client.cred.xml` à l'emplacement référencé par ce scénario est absent sur RDC-07. Aucun identifiant invité n'a été affiché ou recherché ailleurs.

Les preuves historiques G2 décrivent deux invités Windows Server 2025 Standard 26100 x64 pour le contrôleur et le client Speed8. Les versions et identités à l'intérieur des invités n'ont pas été relues aujourd'hui. La disponibilité d'une session interactive, d'un accès console et de captures WPF est inconnue. Le banc pourrait accueillir le futur MSI client sous réserve d'accès, d'un prévol de l'invité et d'une isolation effective. Aucune couverture Windows 11 n'est établie.

## Preuves historiques réutilisables

- `docs/evidence/g2-pnp-cause-20261116/README.md` décrit le 16 novembre une recette native TLS/Wintun entre les deux invités Server 2025, avec ICMP 20/20, écho TCP intègre 1 Mio, UDP 100/100, reconnexion et retrait après révocation CRL. Certificats et paramètres étaient des fixtures LAB. Les mesures courtes et l'ancien commit ne démontrent pas le MSI actuel ou la qualification L2.
- Le même document décrit une installation vierge d'un ancien ZIP serveur signé, démarrage du service de gestion en attente et refus des données. Il ne s'agit pas de l'installation du MSI 1.0.49.
- `docs/evidence/vip-native-speed8-20261125/report.json` rapporte un test natif d'alias et de relais dans un seul invité, et indique explicitement que le trafic VPN L2/L3 et le MSI signé n'ont pas été testés. Un nettoyage de transfert avait reçu un refus de stratégie, conservé tel quel.
- `lab/evidence/srv01-speed8-20261110/README.md` documente un banc et d'autres transports. Ses chiffres ne sont pas des mesures SSL-VPN.

## MSI serveur interne

Dernier candidat relevé sous `Releases/Serveur` par date et version, `Releases/Serveur/1.0.49/Recette-interne/Kermaria-VPN-Server-1.0.49-x64.msi`, 292421632 octets. `Get-FileHash -Algorithm SHA256` retourne `3A3E0A5E476ADEF3534530C667600C92B0633334D748C30BD63714D700AF980E`, identique au fichier `.sha256` et à la provenance. `Get-AuthenticodeSignature` retourne `Valid`, certificat d'une autorité interne HOME.BZH, empreinte SHA-1 `77931DA59EA5084AA8538C084B816C2CBFEEA034`, sans certificat d'horodatage retourné. Cela reflète la vérification sur ce poste et à cette date.

La filière `server/production-edition/msi/Build-Msi.ps1` épingle le hash et le signataire du bundle, signe les exécutables et le manifeste CMS, construit avec WiX puis signe le MSI Authenticode. La provenance du candidat indique le commit source `34315951c3c18de10de7a5b14059dfaa66dfa276`, le scope `RECETTE_INTERNE`, et une vérification antérieure des tables, du manifeste signé et de 2 392 fichiers extraits. Ces vérifications de contenu sont rapportées par la provenance et n'ont pas été rejouées ici. La provenance indique `nativeTestsPerformed: false`. `docs/context/PROJECT_STATE.md` rapporte une mise à niveau antérieure sur SRV-25, hors périmètre de la présente mission et non vérifiée durant ce relevé.

## Scénarios et limites

| Scénario | Verdict présent |
|---|---|
| Inventaire VM et types des commutateurs | PASS en lecture hôte, instantané daté |
| Installation serveur MSI sur VM vierge | BLOCKED, aucun invité vierge et accessible confirmé |
| Installation futur MSI client et captures WPF | NOT RUN, paquet futur absent, accès invité interactif et OS courant non vérifiés |
| TLS 1.3, L2/TAP, L3/Wintun et trafic bidirectionnel du candidat actuel | NOT RUN |
| Authentification, ACL, isolation, DHCP/DNS/ARP, révocation, reconnexion, performance et nettoyage | NOT RUN pour le candidat actuel |
| Pont physique et trames 802.1Q | NOT RUN, équipement physique hors périmètre |

Pour reprendre, disposer d'un banc Windows KVP dont les identités invité, l'accès et l'isolation effective sont confirmés, et d'une VM dédiée dont l'état vierge est établi. Vérifier également l'accès à une session graphique avant de promettre des captures. Les journaux, checkpoints et refus existants doivent rester intacts.

## Complément V213 — canal d'administration et transfert, 2 décembre à 10:37–10:38 UTC

`lab/v2-13/New-CleanQualificationVm.ps1` documente les noms d'invité attendus `KVP-V213-C1`, `KVP-V213-C2` et `KVP-V213-SRV`, ainsi que l'identité locale de qualification créée à l'origine. `lab/v2-13/Invoke-CandidateControl.ps1` et `Copy-ToCandidateVm.ps1` utilisent WinRM vers SRV-01 puis `Invoke-Command -VMId` ou `New-PSSession -VMId` avec un fichier d'accès propre au rôle. Le script de transfert contrôle le nom Hyper-V, le nom invité, la protection du répertoire cible et le SHA-256 du fichier transféré par blocs.

Contrôle local `Test-Path` uniquement, sans lecture des secrets : les trois fichiers `private/Client.cred.xml`, `private/Peer.cred.xml`, `private/Server.cred.xml` et les trois fichiers `evidence/vm-created-{Role}.json` sont absents du répertoire historique `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-13`. Le script de création décrit Windows 11 25H2 pour les clients et Windows Server 2025 pour le serveur, mais ces médias historiques ne vérifient pas les versions actuellement installées.

`Test-WSMan KERMARIA-SRV-01.home.bzh` répond. `Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh` a ouvert une session sous l'identité courante et `Get-VM -Id`, `Get-VMNetworkAdapter` et `Get-VMIntegrationService` ont confirmé les trois ID et l'unique carte sur le switch privé déjà relevé. Les trois VM sont Off. L'interface de services d'invité Hyper-V est désactivée sur chacune. Aucune modification de service ou de VM n'a été effectuée.

**Canal bloquant :** les objets d'authentification et relevés d'identité requis par le parcours PowerShell Direct V213 sont absents de l'emplacement documenté. La réponse WinRM et l'accès Hyper-V hôte ne démontrent pas l'authentification invitée. Le transfert du MSI est prévu par le script, mais reste non exécutable et non vérifié sans session invitée et identité contrôlée. L'interface de services d'invité désactivée ne constitue pas un transfert opérationnel constaté. Aucun MSI n'a été copié. Aucun invité n'a été démarré, car l'accès sûr préalable n'est pas confirmé. Installation vierge, version réelle, état SDL et session WPF restent inconnus.

## Contrôles indépendants effectués sur Windows

Source client `a7d76e03058876313ddc41d7dcaddd7266b118b4` sur `main`. Poste de développement Windows 11 Enterprise 26H2, build 26300.9974. Les essais suivants ont utilisé des processus locaux et des données de recette. Les services VPN installés sur le poste étaient arrêtés lors de la capture.

| Commande ou vérification | Résultat et portée |
|---|---|
| `cargo test --locked -p kvp-server --test local_password_tls_loopback --test ssl_tls_fabric` | `PASS`, 10 tests réussis, dont un scénario WSS existant, et 1 scénario à fixture externe rejoué ci-dessous. Sockets TLS réels sur boucle locale avec trames de test. Password sans certificat client, ACL d’adresses, routage IPv4 bidirectionnel, isolation, renouvellement des droits, expiration et révocation exercés. |
| `dotnet run --project server/control-api/CommercialAuth.Tests -- --export-first-vlan-fixture <fichier>` puis test Rust `first_vlan_from_commercial_console_compiler_admits_and_transports_frames -- --ignored` avec `KVP_FIRST_VLAN_FIXTURE` | `PASS`. Le moteur accepte la politique produite par le compilateur de la console et fait transiter les trames de test. L’authentificateur est celui de la fixture. |
| `dotnet run --project windows/client/Kermaria.L3Active.Client.Tests -c Release` | `PASS`. 69 assertions de sélection, plus les suites de contrat IPC, santé, politiques et démarrage. |
| `dotnet run --project windows/client/Kermaria.L3Active.Client.UiTests -c Release` | `PASS`. 30 contrôles WPF sur les deux modes, la durée, la politique, le parcours de connexion et l’annulation. 20 contrôles WPF d’import et scénario WPF Ethernet direct réussis. Aucun appel VPN dans cette suite. |
| `Kermaria.Agent.Tests` avec `--client-machine-policy`, `--managed-local`, `--alwayson-binding`, `--direct-ethernet` | `PASS`. Refus de politique, transition réelle du contrôleur de test, affectation, garde de reconnexion et refus de repli TLS. Les régressions Always On ont été exercées sur doubles. |
| Projets `AlwaysOn.Tests -- --regressions-only` et `AlwaysOnNative.Tests` | `PASS`. 19 régressions et 10 scénarios d’adaptateur sur doubles, dont politique temporairement illisible, reprise et nettoyage incertain. |
| WPF signé du client 1.0.14 lancé depuis la sortie de build | `PASS` pour l’ouverture en mode simple et l’affichage du diagnostic service indisponible. `GetWindowDpiAwarenessContext` rapporte PerMonitorV2. La capture n’établit ni connexion ni changement de DPI entre écrans. |

[Mode simple, binaire signé du MSI](client-mode-simple.png) · [Mode avancé, même interface WPF avec fixture explicitement marquée](client-mode-avance-fixture.png)

## MSI client 1.0.14

- `Build-ProductionCandidate.ps1` avec .NET 10, WiX 5.0.2, les SDK épinglés et le certificat de recette du paquet précédent. `PASS` sur le contrôle de valeurs connues avant signature, 1 118 fichiers et 0 alerte. `Test-MsiTables.py` a validé l’identité, la mise à niveau même famille, le choix de configuration et la séquence de rollback.
- `wix msi decompile -x` sur la copie livrée. Les 1 118 fichiers extraits ont le même ensemble d’empreintes que le manifeste. Le fichier WPF identifié dans la table MSI correspond individuellement au fichier capturé, SHA-256 `80F54DF86C51571B6BC8A467376AEF6292CF68669B0CA4F4F4527ECA1840B91C`.
- `Get-AuthenticodeSignature` rapporte `Valid` avec le signataire interne et sans certificat d’horodatage. Le SHA-256 du MSI posé sous Releases est `ABF6CF4124D18F82D046B1B0035E30BA4AD6FB93A84DCDFA0D210D55139CC017`. Le paquet porte `NO_GO` pour la production. [Provenance client](../../../Releases/Client/1.0.14/Recette-interne/Kermaria-VPN-Client-1.0.14-x64.msi.provenance.json)

## Recette à reprendre sur les installations

| Scénario | Verdict pour 1.0.49 / 1.0.14 |
|---|---|
| Installation vierge, assistant, hubs, groupes, VLAN, ACL, publication puis export/import | `BLOCKED`, banc isolé accessible requis. Le chemin compilateur vers fabric a une preuve partielle. |
| Password, AD individuel et par groupe, certificat seul et modes combinés, validation serveur | `NOT RUN` sur les MSI installés. Les tests de boucle locale et les preuves historiques restent limités à leurs environnements. |
| L2/TAP-Windows6, DHCP/DNS/ARP, pont physique et tags 802.1Q | `NOT RUN`. Le pont physique exige une interface et un segment autorisés avec capture des trames. |
| L3/Wintun, routes, trafic bidirectionnel, ACL et isolation | `NOT RUN` sur les candidats installés. |
| Révocation active, interruption réseau, coexistence VPN, débit, latence, MTU, stabilité et restauration réseau | `NOT RUN` sur les candidats installés. La reprise locale du code est couverte par composants. Le chemin par mot de passe n’a pas de reconnexion silencieuse qualifiée. |
| Client standard, tray, notifications, thèmes, DPI, français/anglais et stratégie | `PARTIAL`. Mode simple et dialogue d’authentification traduits. Plusieurs écrans avancés restent en français. Valider sur MSI installé, avec des changements de thème/DPI et une vraie session. |
| Parcours avancé complet, statistiques SSL-VPN et mises à jour | `PARTIAL`. Diagnostic sur observation du service et journal d’interface disponibles. Compteurs de session SSL-VPN, édition et export génériques depuis le client et mise à jour restent incomplets. Le serveur fournit l’export de ses profils. |
| GPO/MDM, désinstallation et Always On avant ouverture de session | `PARTIAL`. Politique locale protégée et refus testés par composants. Distribution entreprise, cycle MSI natif et chemin Always On signé avec son autorité restent à qualifier. |

[Guide utilisateur](../../CLIENT_WINDOWS_UTILISATEUR.md) · [Guide administrateur](../../CLIENT_WINDOWS_ADMINISTRATEUR.md)

Le poste de développement ne présentait ni exécutable Windows Sandbox ni jeton administrateur élevé lors du prévol d’une solution de repli. La recette de l’installation n’a pas été tentée sur ce poste.

## Tableau SRV-09

Publication des cinq fichiers documentaires dans le volume en lecture seule du conteneur de tableau de bord. Le conteneur sert le HTML et les quatre sources du référentiel avec les empreintes des fichiers préparés. Le poste de développement a reçu le tableau via HTTP sur le port interne 18088, SHA-256 `106163FAEEFC6D3CBB6C25C2E84CFB40D9207937DDF69715620E69FAAFE94BD3`. Le contrôle HTML confirme 41 chantiers, les totaux et les ancres. Les données précédentes restent en copie de retour arrière sur SRV-09.
