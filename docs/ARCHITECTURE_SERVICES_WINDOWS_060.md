# Kermaria VPN 0.6.1 — cinq services Windows

**Actualisation du 9 novembre à 19:06 Paris :** les cinq services sont maintenant déployés sur RDC-07, l'API SRV-25 est en 0.6.1 et un seul test de connexion utilisateur Kerberos a réussi. Voir [déploiement réel](DEPLOIEMENT_061_KERBEROS_RDC07_SRV25.md). Le présent document conserve le détail de la validation préalable en VM.

Sources du paquet final : `880761c4` ; première intégration `848259ac`. Un seul produit MSI **Kermaria VPN**, ProductVersion 0.6.1. La FileVersion 1.0.6.1 continue la convention croissante déjà installée ; revenir à une version de fichier 0.6.1 ferait régresser la comparaison des fichiers MSI existants. L'interface affiche la version produit.

## Responsabilités réelles

| Service SCM | Responsabilité | Processus | Démarrage installé |
|---|---|---|---|
| KermariaVpnService | Point de contrôle utilisateur, relais IPC conservant l'identité Windows, observation périodique des autres services | ServiceHost, rôle supervisor | Automatique |
| KermariaVpnTunnel | Session QUIC/TLS, Wintun, trafic et ressources réseau détenues, fermeture et reprises transitoires | Agent, --service-tunnel | Automatique |
| KermariaVpnTrayManager | Enregistrement et expiration des battements de l'interface, par utilisateur et session Windows, vérification du processus appelant | ServiceHost, rôle tray | Automatique |
| KermariaVpnUpdater | Pipeline existant de mises à jour signées, contrôles MSI, helper et santé de l'installation | Update.Service, --service-updater | Manuel, non activé par l'installation |
| KermariaVpnPolicy | Validation de l'identité installée, du profil et du contexte de confiance avant ouverture et périodiquement pendant la session | ServiceHost, rôle policy | Automatique |

Il s'agit de cinq services `ownProcess`. Les trois rôles ServiceHost utilisent le même exécutable signé, dans trois processus séparés. Les quatre services automatiques sont démarrés par le MSI. L'updater reste manuel : sa migration de contexte et le relais automatique depuis les helpers déjà publiés ne deviennent pas qualifiés du fait de ce changement d'architecture.

L'interface WPF et l'icône restent dans la session utilisateur. La clé HKLM Run lance le compagnon avec `--tray` à l'ouverture de session. Une instance par utilisateur et session est conservée ; une nouvelle ouverture réaffiche la fenêtre existante, et sa fermeture la masque dans la zone de notification. Le service TrayManager ne crée aucune fenêtre en session 0. Il constate la présence du compagnon ; la relance automatique d'une interface plantée n'est pas implémentée.

## Contrôle et confiance

```mermaid
flowchart TD
  UI[WPF et icône en session utilisateur] -->|IPC avec défi et identité Windows| S[KermariaVpnService]
  UI -->|Battement par session| R[KermariaVpnTrayManager]
  S -->|Relais sous identité de l'appelant| T[KermariaVpnTunnel]
  T -->|Profil et identité à valider| P[KermariaVpnPolicy]
  T --> Q[QUIC TLS et Wintun existants]
  U[KermariaVpnUpdater] -->|Maintenance contrôlée| T
```

Les canaux vérifient le PID SCM du serveur et son compte SYSTEM. Le canal des politiques exige aussi que le client soit le processus du tunnel ou du superviseur. Les messages sont bornés et associés à un défi ; les utilisateurs réseau, anonymes ou non autorisés ne peuvent pas commander le tunnel. Le canal interne du tunnel exige le passage par le superviseur pour les appelants non SYSTEM. La maintenance demeure réservée à SYSTEM. Les méthodes d'authentification distantes ne deviennent pas interchangeables : le relais conserve l'identité de l'appelant pour Kerberos, et aucun succès Kerberos natif n'est revendiqué par les tests de services.

Le service Policy renvoie une décision fraîche liée au condensat complet du profil installé. Le tunnel vérifie identité de service, concordance du profil, décision positive et fraîcheur. Une décision absente, modifiée, périmée ou refusée ne permet pas l'ouverture. La validation est répétée pendant la session. Les droits réseau signés, la révocation, l'admission QUIC et la propriété des routes restent contrôlés par le code existant. Aucun script arbitraire n'est exécutable par ce nouveau service ; un éventuel contrat d'exécution de scripts autorisés reste à développer.

Le superviseur observe les services toutes les quinze secondes, même sans interface. Son diagnostic distingue **état SCM**, **réponse IPC**, **état du tunnel** et **trafic non mesuré**. Des services Running n'engendrent pas un état Connected. Le trafic de bout en bout n'est pas inféré de l'état de ces processus.

## Démarrage et reconnexion

Le fichier optionnel, protégé comme les autres configurations machine, est `C:\ProgramData\KermariaVpnL3Active\service-runtime.json` :

```json
{"schema":"kermaria-service-runtime-v1","startupProfileId":null,"reconnect":true,"maximumRetries":5}
```

Sans profil de démarrage explicite, aucun VPN ne s'ouvre au boot. Un profil automatique doit fonctionner avec une identité machine autonome ; un profil exigeant la session Kerberos d'un utilisateur est refusé pour ce démarrage avant ouverture de session. Une demande manuelle de déconnexion ou la maintenance suspend la reconnexion. Les reprises sont bornées avec délai croissant ; les erreurs d'identité, de politique, de format ou le refus d'authentification ne déclenchent pas un repli vers une autre méthode.

Le profil de transport propose `AutomaticTransportBinding`, désactivé par défaut pour conserver les liaisons déjà configurées. Lorsqu'il est explicitement activé, l'adresse locale physique est sélectionnée via la route système ; le tunnel détecte sa disparition et peut réessayer avec la nouvelle liaison après fermeture. Ce mécanisme ne constitue pas une qualification de tous les changements de Wi-Fi, de DNS, de NAT ou de route par défaut.

## Installation et récupération

L'UpgradeCode actif est conservé ; les deux anciens services sont retirés par la désinstallation majeure avant l'installation des cinq nouveaux. Les répertoires ProgramData et les journaux anti-rejeu conservent leurs identifiants historiques. L'installation ajoute les dépendances Supervisor → Policy/Tray et Tunnel → Policy, sans cycle.

Le premier MSI 0.6.0 utilisait l'action Windows Installer annoncée avec l'avertissement WIX1149. L'essai natif a confirmé son échec 1939 / erreur 5 lors de la configuration de récupération ; le MSI est revenu à l'ancien produit et ses services. Le paquet final 0.6.1 remplace cette action par un configurateur natif borné, exécuté par le MSI sous SYSTEM après installation des services et avant leur démarrage. Il exige son propre emplacement dans le produit installé, vérifie au préalable les cinq noms, exécutables, arguments et comptes SCM, puis utilise les droits QUERY_CONFIG, CHANGE_CONFIG et START requis pour ces actions. Aucun nom de service, commande ou script arbitraire ne peut lui être fourni.

Ce configurateur impose trois redémarrages SCM à 10, 30 et 60 secondes, reset après 86400 secondes, et active les actions sur sorties en erreur. Il relit les délais et journalise les opérations. Les valeurs sont également relues par le scénario natif. Les erreurs fatales du ServiceHost produisent une sortie non nulle ; un arrêt administratif normal n'est pas traité comme une panne à réparer.

## État de vérification

Compilations Agent, ServiceHost et interface réussies. Tests logiciels agent, interface et updater réussis ; les nouveaux cas vérifient notamment les messages bornés, le refus sans politique fraîche, la liaison au profil, les reprises et la distinction Running/Connected. Le vrai MSI signé a passé la lecture de ses tables : cinq services, arguments, dépendances, démarrages, Run et récupération. Les tests à doubles et le MSI de structure initial ne constituent pas une installation native.

Le scénario natif utilise la seule VM existante KVP-V213-CLIENT-CLEAN-20261108, ID `f63fc396-0141-4d39-b064-9f852637a7c1`, UUID invité `E11AA6A5-1CDA-4A87-BFE6-C1A63004D2E3`. Le checkpoint de retour `e6328499-2c25-4236-8073-881c10ab4a66` précède la migration. Aucun nouveau clone n'a été créé. Le test est dans `lab/services/Test-FiveServicesVm.ps1` ; `Complete-FiveServicesVm.ps1` termine les lectures après un défaut de reconnaissance du nom localisé du compte de tâche.

Résultat final, 9 novembre à **18:49 Paris** : un seul produit **Kermaria VPN 0.6.1** installé depuis 0.3.8 ; superviseur, Policy, TrayManager et Tunnel Running/Auto ; Updater Stopped/Manual. Le journal MSI confirme sa sortie 0. La sonde SYSTEM a traversé le superviseur vers le tunnel, puis les contrôles IPC des services Policy et Tray, sans interface utilisateur. L'état est resté **Idle**, trafic **NotMeasured**.

Une seule panne de processus a été provoquée, sur Policy. L'événement SCM **7031**, RecordId **549**, daté de **17:45:23.875 UTC**, annonce son redémarrage après 10000 ms. Le service est revenu Running dans un nouveau processus ; la lecture finale confirme que les IPC sont de nouveau disponibles. Les trois délais et le reset sont lus dans SCM pour les cinq services. Les **424 fichiers de configuration et journaux existants** sont toujours présents et de même SHA-256. La VM n'a que son adaptateur Ethernet et aucune route par défaut, comme attendu pour ce réseau de laboratoire isolé.

Il ne s'agit pas d'une réussite au premier essai : une préparation supposait à tort une route par défaut et a été corrigée avant installation ; le MSI 0.6.0 a échoué puis a été corrigé en 0.6.1 ; une dernière garde de la sonde comparait le nom anglais SYSTEM au nom français Système. Ce dernier cas a été vérifié sur le SID réel S-1-5-18 et corrigé sans changer la sécurité de la tâche. La finalisation n'a réinstallé aucun MSI et n'a provoqué aucune panne supplémentaire. Les erreurs, rollback MSI et reprises sont conservés dans les preuves. Le relais IPC omet maintenant ProfileId nul, conformément au contrat strict du tunnel ; un test de régression couvre cette sérialisation.

Pas de migration de RDC-07 ou SRV-25 dans ce scénario. La restauration de checkpoint n'a pas été exécutée. Le nouvel updater, le rollback automatique d'une mise à jour distribuée, le démarrage VPN avant session, Kerberos relayé, le rendu graphique et la mobilité réseau ne sont pas déclarés validés nativement par cet essai de services. La liaison de laboratoire conserve son ancienne identité de laboratoire ; cela n'est pas la PKI de la paire réelle AD CS.

Le transfert volumineux initial vers l'hôte passait par le tunnel actif de RDC-07 et a été lent. L'utilisateur a ensuite autorisé une pause et une reconnexion ; au contrôle précédant le transfert corrigé, le client était déjà Idle. La copie a donc conservé cet état, sans forcer de déconnexion. À la clôture, la commande de connexion autorisée a rétabli **Connected sur RDC-07 en version 0.5.1**, observé à **17:50:43 UTC** dans `rdc-final-state.json`. Aucun nouvel essai de trafic n'a été ajouté à cette restauration. Ce transfert ne constitue pas un benchmark contrôlé des performances du VPN.

Paquet final : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\kermaria-vpn-0.6.1\Kermaria-VPN-0.6.1.msi`, SHA-256 `9541606EDBBB78E3FB8EDA11ACB275B185706C2F36282ABFFD755B09D675A5D5`. Preuves sous `services-060-20261109` au même niveau : `vm-before.json`, `native-msi-failure.txt`, `native-scenario-msi-060-failure.json`, `native-scenario.json` (garde de tâche localisée), `native-post-install-read.json`, `native-completed.json`, manifestes et empreintes des transferts. Le premier fichier de transfert partiel et les erreurs ne sont pas effacés.
