# Contrat des sessions multiprotocoles — 13 novembre 2026

Branche `codex/v08-multiprotocol-20261113`, base `3fb95089`. Fournisseurs existants conservés : QUIC/TLS Kermaria, Windows RAS pour IKEv2 et L2TP/IPsec, WireGuardNT officiel. Aucun fichier Web/WPF ni pilote modifié. Ce document constitue le contrat à intégrer par le responsable des interfaces.

## IPC du service

Deux opérations de consultation s'ajoutent au pipe existant et passent par le superviseur existant sans interprétation supplémentaire :

```json
{"Version":1,"Challenge":"<défi reçu du service>","Operation":"SessionStatus"}
{"Version":1,"Challenge":"<défi reçu du service>","Operation":"ProtocolStatus"}
```

Pas de paramètre de connexion sur ces opérations. Même authentification locale, DACL, vérification du superviseur et remplacement du défi que pour les opérations historiques. Une session appartenant à un autre SID est refusée, hors processus SYSTEM. Les consultations ne déclenchent ni connexion, ni Kerberos, ni découverte distante. Les opérations et réponses historiques restent inchangées.

Réponse : `Version`, `Mode`, `State`, `Result`, `Session`, `Availability`. `Session` est null avant toute tentative. `Availability` est null sur `SessionStatus` et contient six entrées sur `ProtocolStatus`. Les DTO sont dans `shared/Kermaria.ServiceProtocol/VpnSessions.cs` ; la casse JSON suit les noms C# comme les messages IPC existants.

## Instantané de session

`Schema=kermaria-vpn-session-v1`, `AttemptId` neuf à chaque tentative/reconnexion, `RequestedProtocol`, `ProfileId`, `SubjectSid`, `State`, `UpdatedAt`, `Observation`, `DisconnectReason`.

`Observation` provient des fournisseurs après contrôle de l'admission, de la négociation et de l'interface. Elle contient le protocole établi, le transport, l'organisation et le hub, l'index et le GUID de carte, l'adresse réellement observée, les préfixes autorisés, les routes IPv4 effectivement lues, les DNS effectivement énumérés et séparément ceux autorisés, les compteurs natifs disponibles, la dernière poignée de main disponible, l'expiration/révision connues, le périmètre de preuve, l'UUID machine et l'empreinte publique cliente lorsqu'ils sont disponibles.

Les routes automatiques de Windows peuvent figurer dans `Routes` sans figurer dans `AuthorizedPrefixes`. Les DNS énumérés peuvent aussi contenir des valeurs automatiques Windows : leur présence ne constitue pas une autorisation. Ne jamais déduire des droits des observations. Ne jamais déduire une adresse ou une interface à partir du profil.

La vérification DNS IPv4 reconnaît uniquement les trois valeurs de découverte Windows `fec0:0:0:ffff::1`, `::2`, `::3` comme des valeurs automatiques distinctes des résolveurs IPv4 configurés. Elles restent dans l'observation brute et ne deviennent jamais des droits. Tout autre DNS IPv6 ou toute adresse IPv6 routable sur la carte du bail IPv4 est refusé. Aucune protection IPv6 Windows n'est désactivée.

`Observation` n'est exposée comme active que si le contrôleur est `Connected`, les preuves ont moins de trois secondes et l'échéance connue n'est pas dépassée. Sinon un contrôleur encore `Connected` est rendu `Unverified` dans ce nouveau contrat. Une fermeture efface les observations actives. Les champs indisponibles restent null. Les tableaux sont copiés à l'entrée et à la sortie pour empêcher une modification concurrente de l'instantané.

Motifs publics bornés : `cancelled`, `authorization_denied_or_revoked`, `configuration_or_evidence_invalid`, `timeout`, `engine_failure`, `cleanup_unconfirmed`, `session_ended`. Aucun message brut d'exception, secret, configuration WireGuard privée ou enveloppe de droit n'est renvoyé.

## Catalogue de disponibilité

Chaque entrée sépare `Implementation`, `Installation`, `Configuration`, `Authorization`, `Gateway`, `ObservedAt`, `DiagnosticCode`.

- `implemented` décrit le code compilé des quatre fournisseurs intégrés.
- `payload_present` / `payload_absent` constate seulement la présence du fichier local nécessaire, jamais son chargement sécurisé, le démarrage de RAS ou une installation fonctionnelle complète.
- `configured` décrit la présence d'au moins un profil du protocole ; ce n'est pas une autorisation.
- `authorized_session` et `observed_session` exigent l'instantané récent de la session correspondante. En dehors de cette session, les deux valeurs restent `unknown` ; elles ne sont jamais déduites d'un ancien succès ou d'un catalogue compilé.
- SSTP : `activation_disabled`. OpenVPN : `external_lab_only`. Ils restent hors sélection active, car les fournisseurs communs et leur admission ne sont pas intégrés.

Pour choisir un profil : conserver la requête `Connect` explicite et la validation serveur. Aucun repli automatique vers un autre protocole après un refus. Le service renouvelle les droits Kerberos/mTLS du chemin géré ; le contrat de consultation n'autorise rien.

## Adaptateur d'admission gérée

Le bootstrap WFP existant ne permet que TCP/5093 vers la passerelle native. Le client n'attend donc plus d'ICMP avant confirmation. La requête de confirmation utilise mTLS, une socket liée à l'IP et à l'index natifs (`IP_UNICAST_IF`), et une route vers le pair vérifiée. Le bail signé est validé, puis une nouvelle observation doit confirmer le même protocole, le même index et la même IP avec une négociation active. Les DNS sont appliqués après ce contrôle et avant publication de `Connected`.

Le délai, l'absence de négociation ou un changement de protocole/interface ferment la tentative. Les refus d'identité/autorisation ne sont pas réessayés. Le superviseur conserve le même profil et le même protocole pour ses reprises de connectivité bornées.

Le magasin natif de laboratoire peut être fourni explicitement par le banc interne pour éviter toute collision avec le magasin du service installé. Cette option n'est exposée ni en IPC, ni par variable d'environnement ; les mêmes contrôles de fichiers privés, UUID, signature, SID, profil, organisation, routes, révocation et anti-rejeu s'appliquent.

## Portée de validation

Les contrôles sur doubles et les connexions natives sont distingués dans `RAPPORT_MULTIPROTOCOLE_20261113.md`. Une compilation ou un `authorized_session` du banc LAB_ONLY ne constitue pas une recette de l'administration Kerberos, de la passerelle Host/WFP intégrée ou d'un MSI.
