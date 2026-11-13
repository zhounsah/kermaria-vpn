# Phase 10D — préparation QUIC et PKI, 4 novembre 2026

**LAB_ONLY — NO-GO pour le lancement et l'admission.** Source gelée `38cc22ef86102ddad68331daf41a4589a451375f` ; [preuves et empreintes](../lab/evidence/phase10-realdata-trial/reprise-quic-pki-20261104/README.md). Les builds locaux sont disponibles, non déployés et non qualifiés en VM. La topologie G1 et le paquet pilote/service G2 restent à valider. Aucun listener n'a été démarré pour cette préparation.

## Dépendances et choix de topologie

Le plan historique utilise deux segments Private sans route entre eux : client A ↔ relais sur le segment A, client B ↔ relais sur le segment B. La dernière observation documentée attribue `198.18.10.1/24` et `198.18.20.1/24` au relais, `.2` aux clients correspondants ; QUAL est sur un troisième switch, A a un Scaffold et B aucun pilote observé. Ce relevé est historique, pas une garantie actuelle. G1 doit identifier **deux VM DATA_TRIAL effectives**, leurs UUID, interfaces, adresses et liaisons Private, exclure NAT, forwarding, pont, route par défaut et chemin direct A↔B, et faire approuver explicitement toute modification avec retour arrière. Ces adresses ne sont qu'une proposition LAB_ONLY.

G2 doit fournir pour chaque VM jetable un pilote DATA_TRIAL exact, INF/CAT, signature et installation autorisées, identité PnP/LUID/MAC et retour arrière vérifié, ainsi que l'agent issu du même état source, vérifié par hash. Les étapes de déploiement, configuration et démarrage restent soumises à leurs autorisations propres. Les vérifications de contrôle réseau et les récupérations CRL ne sont pas une preuve VPN.

**Contrainte concrète :** `phase10_guest_fixture.py` et `kvp-crl-host-lab` imposent actuellement les adresses `198.18.10.1` et `198.18.20.1` pour les CDP ; le client synthétique historique impose aussi les endpoints A/B. Le [plan intégré](PHASE10D_TOPOLOGIE_ROLLBACK_REPRISE_20261104.md) reprend ces adresses sur **deux nouveaux switches Private distincts des anciens**, sous réserve d'une vérification préalable des identifiants et des routes. Aucun chevauchement L2 ou chemin direct vers les anciennes VM n'est accepté. Cette compatibilité statique ne valide aucun listener ni aucune connexion. La connectivité des deux segments doit être prouvée depuis les comptes réels, ainsi que l'absence de chemin direct ; ping seul est insuffisant.

## PKI et politique à préparer au plus près du run

La campagne historique est expirée et ne doit pas être réutilisée. Attendre les MAC PnP réelles distinctes, une topologie autorisée et une fenêtre complète : le générateur existant produit une politique Ed25519 valide deux heures, des certificats et une CRL valides quatre heures et une CA valide huit heures. Les dates exactes sont à relever en UTC après génération, puis à recontrôler avant chaque étape ; ne jamais supposer la validité à partir de ces durées. La clé de CA n'est pas conservée : pour une nouvelle CRL ou une révocation X.509, il faut une nouvelle campagne, sauf développement et validation d'une autre PKI. La révocation KVP3 par politique signée est distincte.

Dans un poste Windows autorisé, avec `pwsh`, Python et `cryptography`, après contrôle de l'heure et des dépendances, la commande prévue hors Git est :

```powershell
pwsh -NoProfile -File lab/interop/tests/Phase10-PolicySigning-LAB.ps1 -Action Init -RunId <RUN_ID_NEUF> -MacA <MAC_PNP_A> -MacB <MAC_PNP_B> -CrlPort 18080
```

Les chevrons sont des champs à remplacer. Le lanceur vérifie une DACL protégée, les points de réanalyse et un dossier hors Git ; vérifier également les parents, sauvegardes et accès effectifs. Ne pas publier la sortie de secrets. Garder séparément et sous ACL la clé de signature Ed25519, les clés serveur, les PFX et mots de passe distincts, la clé HMAC de journal et le jeton éventuel. Le serveur reçoit les deux identités serveur, la CA publique, la politique et sa signature, la clé publique et le journal anti-rejeu ; chaque client reçoit uniquement sa propre identité et la CA publique. Le dossier HTTP séparé contient seulement `ca.crl` et `crl-endpoints.json`. Ne jamais commiter ou imprimer de clé ou jeton.

Relever SHA-256 des seuls objets publics, empreintes DER des deux clients distincts, SAN serveur, EKU, dates, signature de la CRL, CDP et signature Ed25519. Vérifier correspondance certificat client ↔ identité/port/MAC/VLAN du miniport et ACL autorisant les seuls flux voulus ; deny par défaut. La politique est vérifiée côté serveur : le client fait confiance à l'admission KVP3 de son serveur TLS authentifié, il ne vérifie pas indépendamment la signature de politique. Conserver la révision monotone et le journal HMAC anti-rejeu ; ne jamais le réinitialiser pour accepter une ancienne politique. Vérifier son intégrité et sa persistance après redémarrage autorisé.

## Commandes futures et observation

Après G1, G2 et autorisations applicables, utiliser la procédure de provisionnement approuvée et comparer source/destination par SHA-256. Relever avant/après les processus, sockets, règles de pare-feu et magasins de certificats ; limiter toute règle au seul segment et pair concernés. Les identités service doivent effectivement accéder aux clés. L'hôte CRL ci-dessous n'analyse ni signature, ni échéance : ces contrôles sont externes et obligatoires ; arrêter avant `nextUpdate`.

```text
kvp-crl-host-lab.exe --lab-only LAB_ONLY --public-dir <DOSSIER_PUBLIC> --sha256 <SHA256_CRL> --provisioning-authorization <REFERENCE>
kvp-server-lab.exe 198.18.10.1:4433 <server-a.der> <server-a.key.der> <ca.der> <policy.json> <policy.sig> <public.bin> --second-listen 198.18.20.1:4433 --second-server-cert <server-b.der> --second-server-key <server-b.key.der>
```

Avant le serveur, définir `KVPN_LAB_ALLOWED_PEERS=<IP_A>,<IP_B>`, `KVPN_LAB_POLICY_ORGANIZATION=lab-org`, `KVPN_LAB_POLICY_STATE=<journal>`, `KVPN_LAB_POLICY_JOURNAL_KEY=<chemin_clé>`, `KVPN_LAB_REQUIRE_CLIENT_CRL=LAB_ONLY`, `KVPN_LAB_CLIENT_CRL=<ca.crl>`. Si le contrôle administratif est utilisé, configurer également son organisation, son journal et son jeton protégé selon le manifeste historique, sans afficher le jeton. Contrôler `client_crl_mode` et `enforced=true`. Le serveur charge la CRL client au démarrage : son remplacement ne révoque pas les sessions actives ; une révocation KVP3 et la fermeture effective doivent être prouvées séparément.

Relever PID, chemin et hash du binaire sur disque, puis exactement deux sockets UDP `198.18.10.1:4433` / `198.18.20.1:4433` et deux TCP `198.18.10.1:18080` / `198.18.20.1:18080` par PID, sans wildcard. Le témoin historique `Observe-Server-LAB.ps1` fige **un autre hash serveur** ; il ne valide pas le binaire nouvellement compilé et doit être adapté et revu avant usage. Tester chaque CDP depuis son segment et sous le contexte effectif du service, vérifier chaîne Windows Online et vrai handshake. Les certificats serveur A/B ont chacun son CDP local ; les certificats clients ont deux CDP. Noter le cache Windows et utiliser des URL/CA neuves pour les négatifs, sans purger un cache partagé.

Sur chaque agent, renseigner les variables `KVPN_LAB_SESSION_` définies dans [son README](../windows/client/Kermaria.Agent/README.md) : `ENABLED=LAB_ONLY`, `LOCAL_IP`, `REMOTE_IP`, `REMOTE_PORT`, `SERVER_NAME`, `LUID`, `INSTANCE_ID`, `MAC`, `ORGANIZATION`, `HUB`, `PORT`, `VLAN`, `ROOT_SHA256`, `CLIENT_SHA256`. La configuration `ACTIVE_TRIAL=LAB_ONLY` est exclusive de `PRESENCE_PROBE=LAB_ONLY` et n'est utilisée qu'après G1/G2 et autorisation de l'essai actif. Le port local UDP de l'agent est choisi par l'OS ; ne pas reprendre les ports fixes du client synthétique comme propriété de l'agent.

## Matrice d'acceptation et négatifs

| Scénario autorisé | Résultat attendu et preuve minimale |
| --- | --- |
| A et B valides | TLS 1.3/mTLS, ALPN KVP3, chaînes et CDP, deux identités et admissions distinctes, ports/MAC corrects ; horodatage, PID, codes et journaux des deux côtés. |
| Certificat étranger, expiré, nom serveur erroné ou clé client inaccessible | Refus fermé, aucun KVL0/Connected ; distinguer échec TLS et refus d'admission. |
| CRL absente, invalide, expirée, mauvaise CA ou certificat client révoqué | Refus documenté de la nouvelle connexion ; cache, instantané serveur et nouvelle campagne maîtrisés. Une CRL indisponible mais encore en cache n'est pas une preuve de fail-open. |
| Organisation/hub/port/MAC non autorisés, ACL absente | Refus serveur et aucune livraison pendant la fenêtre mesurée ; un refus de binding par le client seul ne prouve pas le contrôle serveur. |
| Signature modifiée, révision périmée/rejouée, journal invalide | Refus sans remplacer l'état autorisé ; capturer code et audit, puis vérifier l'anti-rejeu après redémarrage autorisé. |
| Révocation KVP3 signée à révision supérieure | Fermeture observée de la session visée et reconnexion refusée ; l'autre client reste admis si politique le permet. |
| Perte transport ou bail | Retrait du lien et arrêt des pompes observés, absence de nouvelle admission sans reprise autorisée. |

Consigner les codes natifs, l'heure UTC et le résultat de chaque processus ; une absence de réception ne porte que sur la fenêtre observée. Pour 10D, corréler KVB2/KBR0, KVA1/KVR0, KVE1/KVE0, deux KPR1/KPH1, KVL1/KVL0, puis `Connected` réel ; pour les données, corréler session/génération/epoch/admission/hash, y compris côté relais. Sa trace `delivery_queued_local` est une mise en file locale, pas une livraison. 10E exige les huit étapes de Windows TX à Windows RX, dans les deux sens et sans chemin de contournement. L'ancien échange synthétique 118/117 ne prouve pas NDIS et ses codes de sortie n'ont pas été capturés.

En fin de run autorisé, arrêter les seuls PID identifiés, constater la fermeture des sockets, préserver les journaux et leur état anti-rejeu, retirer uniquement les objets créés pour ce run selon inventaire et comparer à l'état initial. Ne pas restaurer un checkpoint non qualifié. **G1/G2 non attestés ici ; 10D QUIC et 10E restent NO-GO.**
