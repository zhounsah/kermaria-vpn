# Intégration des transports QUIC et TLS/TCP — 10 novembre 2026

## Résultat et périmètre

Branche `feat/softether-transport-20261110`, créée depuis RC2 `408486fa2759107c7b3474b86aa2b11bbe9d4a20` dans un worktree séparé. Le dépôt principal reste sur `main`. Les ajouts de démonstration Web et WPF de `main` ont été repris sans remplacer les services et le moteur de RC2.

**État : code compilé, recette VPN non exécutée, NO GO fonctionnel pour ce lot. Le seuil de 100 Mbit/s reçus dans chacun des deux sens n'est pas prouvé.** Les résultats historiques de débit présents ailleurs dans ce dépôt ne qualifient pas ces nouveaux binaires.

Le contrat source est [Kermaria_VPN_Integration_Modele_SoftEther_2026-11-09.md](Kermaria_VPN_Integration_Modele_SoftEther_2026-11-09.md). L'instruction utilisateur du 10 novembre remplace sa batterie de tests par une seule recette finale et impose Hyper-V / F: de SRV-01. Les sous-agents ont été lancés explicitement avec `gpt-6.1-terra` ; leurs contextes d'exécution enregistrent ce modèle.

## Architecture effectivement modifiée

- `kvp-transport-quic/src/transport.rs` fournit une session, une fermeture, deux moitiés de flux et des métriques communes. L'API QUIC historique reste disponible ; DATAGRAM n'est pas converti en TCP.
- `tls_tcp.rs` ajoute Tokio/rustls sur TCP : TLS 1.3 uniquement, mTLS, vérification de chaîne, ALPN, messages KVP2/KVP3 et trames Ethernet à longueur `u16` réseau. Aucun protocole binaire SoftEther ni code SoftEther n'est incorporé.
- Le serveur remet les deux transports au même code d'autorisation, de réservation du port, de génération aléatoire de session, d'application de politique et de distribution L2/L3. L'organisation et le hub demandés ne deviennent autorisés qu'après comparaison avec l'identité TLS et la politique signée.
- Le chemin Windows actif utilise `IActiveTransport`. Le chemin NDIS de laboratoire reste dans son orchestrateur et garde ses contrôles d'identité/admission/lease ; `QuicTransportLab` peut fournir un flux TLS KVP3 avec le même binding. Aucun fichier du pilote n'est modifié, compilé ou installé dans ce lot.
- Les états `Connected` existants ne sont pas remplacés par un ACK, un message de diagnostic ou un socket ouvert. Le transport observé est un champ supplémentaire, publié avec l'état connecté du service.

## Configuration opt-in des listeners

Sans variable de listeners JSON, les entrées QUIC historiques et leurs arguments restent inchangés. L'activation du nouveau gestionnaire est explicite :

- serveur LAB : `KVPN_LAB_LISTENERS_FILE`, chemin absolu local vers le JSON ;
- serveur candidat : `KVPN_ACTIVE_LISTENERS_FILE`, mêmes règles de configuration avec les gardes de mode candidat et la CRL obligatoire ;
- wrappers Windows LAB/ACTIVE : champ optionnel `ListenerConfigFile`, fichier JSON sous l'arborescence protégée ProgramData KermariaVPN, vérifié par le wrapper et transmis explicitement au processus enfant.

L'option JSON et `--second-listen` sont exclusives. Les wrappers n'ajoutent pas cet argument quand `ListenerConfigFile` est renseigné. Les arguments d'identité/politique du serveur restent requis. Aucun bind vers HOME.BZH ni aucune règle NAT, pare-feu, bridge ou GPO n'est ajouté par cette configuration.

Exemple de configuration locale, sans identité privée incluse :

```json
{
  "schema_version": 1,
  "revision": 1,
  "listeners": [
    {"id":"quic-4433","enabled":true,"type":"quic_udp","bind":"127.0.0.1","port":4433,"certificate_ref":"configured"},
    {"id":"tls-4433","enabled":true,"type":"tls_tcp","bind":"127.0.0.1","port":4433,"certificate_ref":"configured"}
  ]
}
```

Le gestionnaire accepte 1 à 32 définitions, au moins une activée, ports 1..65535, identifiants uniques et absence de doublon `(IP, protocole, port)`. LAB autorise loopback et les adresses explicites `198.18.0.0/15` ; une adresse d'essai ne prouve pas l'isolation de l'OS. Les pairs exacts non-loopback doivent également être déclarés dans le mode isolé. `certificate_ref` vaut actuellement uniquement `configured` : l'identité est celle chargée au démarrage. Le choix dynamique entre plusieurs identités n'est pas développé.

Les nouveaux sockets sont préparés avant publication de la configuration. Un échec de bind conserve la configuration active. Une révision identique avec un contenu identique est idempotente ; un changement exige la révision courante + 1. Le JSON est écrit dans un fichier temporaire créé exclusivement puis renommé ; un fichier temporaire préexistant est préservé en cas de refus.

Une suppression retire l'admission du listener, conserve les sessions existantes et expose le drainage. Les instances sont distinguées par `instance_id`, y compris quand un identifiant logique est réutilisé pour un autre bind. Les instances sans session sont retirées. La réutilisation immédiate d'un bind QUIC encore occupé par une instance en drainage peut être refusée ; les sessions ne sont pas tuées pour libérer le port.

Le journal est dérivé du chemin de configuration par `with_extension("listeners-audit.jsonl")` : par exemple `listeners.json` donne `listeners.listeners-audit.jsonl`. Il consigne les tentatives de configuration et leur état. Un échec d'audit après publication est retourné comme résultat incertain ; une réponse d'erreur ne signifie donc pas systématiquement que rien n'a changé. La relecture de la configuration est nécessaire.

## Clients et refus de downgrade

Le TAP Linux active le secours au même endpoint par `KVPN_LAB_TRANSPORT_FALLBACK=LAB_ONLY`. Sans cette variable, son comportement reste QUIC. La seule erreur ouvrant ce secours est `Connectivity`, produite à la frontière de connexion QUIC avant l'admission. Un refus de certificat, d'autorisation, de version ou de politique ne déclenche pas TCP.

Les profils Windows existants restent lisibles. La propriété optionnelle `TlsEndpoints` déclare au maximum huit endpoints `{ "Address": "...", "Port": 4433 }` avec le casing des profils existants. Aucun endpoint TLS n'est déduit implicitement d'un profil sans cette propriété. Le nom TLS et les identités du profil restent les mêmes pour les transports.

Sur Windows, les erreurs connues de chemin QUIC ne sont converties en `ActiveConnectivityException` que sans certificat serveur observé/refusé. Les erreurs ambiguës, TLS, ALPN et admission sont bloquantes. Chaque nouveau transport réexécute KVP3 ; le serveur attribue une nouvelle session. Les sessions TCP saines ne migrent pas spontanément à la réapparition d'UDP. Le mécanisme de reconnexion/backoff et de remise en état réseau déjà présent dans le service actif est conservé.

Le client TAP de laboratoire n'acquiert pas une nouvelle gestion automatique des IP/routes/DNS : sa connexion et sa configuration OS restent pilotées par le banc. La reprise transparente, un nouveau format de heartbeat applicatif commun et la conservation de sessions entre nœuds HA ne sont pas livrés. QUIC conserve son keepalive existant ; le chemin TCP utilise les erreurs de flux et les surveillances existantes, sans nouvelle garantie de délai de détection d'une panne silencieuse.

## Administration et observabilité

Canal interne du moteur, authentifié et limité à l'organisation :

- `GET /internal/v1/listeners?organization=...` : jeton de lecture ; snapshot réel et configuration, révision, bind, protocole, instance, sessions actives et compteurs ;
- `PUT /internal/v1/listeners?organization=...` : jeton de contrôle distinct, contrôle de révision et activation par le gestionnaire ;
- les sessions de `/internal/v1/status` ont les champs supplémentaires `transport` et `listenerId`.

L'API Web expose `/api/v1/engine/listeners` et `/api/v1/engine/listeners/config`, avec authentification, permissions serveur, CSRF existant, audit, motif et clé d'idempotence. Une réponse incertaine exige une relecture. L'adaptateur listeners de cette API reste limité au mode LAB_ONLY ; ce lot ne qualifie pas l'administration active de production.

L'interface relit la configuration, y compris les listeners désactivés, avant proposition de remplacement. Elle affiche les métriques du moteur et les instances en drainage ; elle ne les remplace pas par des données fictives. Les compteurs du transport mesurent des trames lues/écrites localement, pas leur livraison à la pile distante. Les erreurs des configurations candidates sont présentes dans le journal et la réponse interne du PUT ; elles ne constituent pas encore des lignes `failed` dans la console, et le GET actuel renvoie `last_error: null`. Les états de tentative `starting`/`failed` ne sont donc pas une supervision UI complète.

Les clients WPF affichent le transport déclaré par le service, et « non communiqué » s'il est absent. Les démonstrations Web `?ui_mock=LAB_ONLY` et WPF `KVPN_UI_MOCK=LAB_ONLY` restent séparées et ne prouvent aucun VPN.

## Builds et limites des preuves

Les journaux, commandes et empreintes sont indexés dans [le dossier de preuves](../lab/evidence/softether-flex-20261110/README.md). Le workspace Rust Windows, ses targets de test en compilation seule, les binaires Linux Release statiques, l'agent et les interfaces Windows, l'API, les wrappers et le Web ont des builds réels. Les projets de tests .NET sont compilés, pas exécutés. Le projet `L3ActiveTransport.Tests` référence maintenant explicitement les deux assemblies partagées qu'il lui manquait, sans fichier MSBuild injecté.

La recette unique est [recette-unique.py](../lab/softether-flex/recette-unique.py) : L2 QUIC, indisponibilité UDP, L2 TLS/TCP, une fenêtre `iperf3 --bidir` avec 100 Mbit/s utiles reçus dans chaque sens, L3 TLS puis retour vers QUIC après nouvelle connexion, captures et nettoyage. Les quotas élevés utilisés par le banc sont signés explicitement ; les limites du produit ne sont pas désactivées pour la mesure.

Cette recette n'a pas été exécutée. La préparation Hyper-V a démarré un invité Ubuntu sur un switch privé dédié avec stockage F:, mais la revue automatique a rejeté avant exécution la commande de transfert de clé SSH temporaire et de connexion. Le motif disponible est `blocked by policy`, sans autre précision. Aucun contournement n'a été tenté. Les trois VM neuves et le switch ont été retirés ; la carte de gestion temporaire du relais et son IP/route ont été contrôlées absentes. Les images, disques et preuves restent sur F:.

Écart de procédure : un lanceur de téléchargement a utilisé à tort `-ExecutionPolicy Bypass` au niveau du processus, puis a été arrêté et retiré. Le relevé ultérieur confirme l'absence du processus ; la baseline des politiques persistantes avant lancement n'avait pas été relevée, donc aucune comparaison avant/après n'est revendiquée.

Restent non qualifiés : tunnel réel de ces binaires, seuil de débit, négatifs TLS et isolation en exécution, rechargement de listeners sous trafic, cycle SCM natif, réseau Wi-Fi/4G, HTTP CONNECT, haute disponibilité et qualification pilote. Aucun GO fonctionnel, production ou distribution installable ne découle de ces builds.
