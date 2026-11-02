# Manifeste de livraison et recette QUIC inter-VM — LAB_ONLY

**État : NON LIVRÉ, NON AUTORISÉ POUR TRANSFERT.** Ce document prépare la livraison ; les `?` doivent être remplacés dans une copie hors Git, datée et protégée, par des relevés indépendants. Un refus de transfert de certificats a été observé auparavant. Aucun procédé alternatif n'est autorisé par ce document. Les VM ne sont pas des cibles tant que l'administrateur n'a pas indiqué explicitement la voie de provisionnement autorisée et son périmètre.

## Cibles et version

| Rôle | Identité Hyper-V connue | IP de contrôle attendue |
|---|---|---|
| A | `KVP-P10-NDIS-TEST-01` / `d581af1b-7270-4374-a5db-fe4f71283374` | `198.18.10.2` |
| B | `KVP-P10-CLIENT-B` / `6ccfd791-95fb-407e-8836-0f16d4f20d7e` | `198.18.20.2` |
| Serveur | `KVP-P10-SERVER` / `c31f4734-7a60-4851-8925-a4c70175a0e1` | `198.18.10.1`, `198.18.20.1` |

Les UUID sont ceux de l'hyperviseur, pas les UUID SMBIOS invités. Relever juste avant l'essai les UUID, IP, interfaces, attaches Private, absence de route directe A↔B, forwarding/ICS/NAT/bridge, nom d'hôte, horloge et compte effectif. La confirmation récente du contrôle plane a été rapportée par l'orchestrateur ; elle ne remplace pas les relevés datés de cette livraison.

| Artefact | Source connue | SHA-256 source constaté | Destination / SHA-256 destination |
|---|---|---|---|
| Serveur Windows Release | `%TEMP%\kvp-p10-agent-b-target\release\kvp-server-lab.exe`, 8 602 624 octets ; code source correspondant au travail `f5e265c`, preuve `lab/evidence/phase10-native-server-build/agent-b-2026-11-02.md` sur branche B | `160D454841DD665F172AB4CBC455A2E1B8A552FEF7D9B39276837B8566F7FF71` relevé localement le 02/11/2026 | chemin exact `?` ; hash invité indépendant `?` ; **non transféré** |
| Ancien serveur dans l'invité | preuve historique `lab/evidence/phase10-native-server-build/1ef6260/guest-transfer.md` | `F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC` | `C:\LAB_ONLY\KermariaVPN-Phase10\kvp-server-lab-1ef6260.exe` ; dernier état actuel `?` ; ne pas confondre avec le nouveau binaire |
| CA publique, certificat serveur DER | `ca.der`, `server.der` de la campagne éphémère à créer ; dates, SAN et chaîne `?` | `?` / `?` | serveur, chemins et hashes `?` ; CA également dans chaque magasin client approuvé, empreinte `?` |
| CRL publique et CDP | `ca.crl` et `crl-endpoints.json` de la même campagne ; deux URL sur `198.18.10.1`/`198.18.20.1`, port HTTP choisi `?`, dates `?` | hashes des deux fichiers `?` | seule `ca.crl` dans un dossier HTTP public distinct des clés, avec nom de chemin exact `?` ; retrieval et chaîne `Online` à vérifier séparément depuis A et B |
| Clé privée serveur PKCS#8 | `server.key.der` de la campagne protégée | hash `?` dans copie privée du manifeste | serveur uniquement, chemin et hash `?` ; jamais Git ni journal |
| Certificats et clés A/B | `clientA.der`, `clientA.key.der`, `clientB.der`, `clientB.key.der` de la campagne | hash individuel `?` dans copie privée | A uniquement pour A et B uniquement pour B ; magasins et empreintes `?` ; procédure autorisée d'import `?` |
| Politique et signature | `policy.json`, `policy.sig`, `public.bin`, révision, période, organisation/hub/ports/MAC et signature `?` | hashes individuels `?` | serveur, chemins et hashes individuels `?` |
| Anti-rejeu | journal de politique préprovisionné et clé HMAC 32 octets distincte | états et hashes individuels `?` | serveur, chemins et hashes `?` ; ne pas réinitialiser après usage |
| Audit administratif | journal préprovisionné, organisation et jeton distinct éventuel | état initial / hash `?` ; jeton hors manifeste | serveur, chemins, ACL et hash `?` ; aucun secret dans Git |
| Outil de recette client | exécutable et dépendances construits depuis commit exact `?` | hashes `?` | A/B, chemins, hashes et permissions `?` |

Les journaux changent à l'exécution : enregistrer leurs hashes source/destination à l'instant de la pose puis avant/après essai avec horodatage ; une différence après écriture ne prouve pas une corruption. Ne jamais archiver les clés, jetons ou contenus de fichiers secrets dans Git, les sorties du harness ou les journaux. Signer les révisions de politique dans l'environnement autorisé, jamais en recopiant une ancienne révision sur le journal anti-rejeu. Prévoir une CRL accessible et validée si la chaîne Windows l'exige : la fixture historique ne démontre pas son fonctionnement inter-VM.

## ACL et configuration à prouver

- Pour chaque répertoire et fichier, consigner propriétaire SID, héritage, DACL complète et accès effectifs du compte de service ; seuls SYSTEM et l'identité de service/administration explicitement désignées ont les droits nécessaires. Les certificats publics peuvent être lisibles plus largement si justifié ; les clés privées et le jeton ne le sont pas. Vérifier aussi les répertoires parents, réanalyses, sauvegardes et comptes privilégiés. DACL attendue exacte `?`, sortie avant/après `?`.
- Port UDP de recette unique non nul `?`, libre sur les deux adresses ; règles nom/ID `?` limitées aux interfaces, adresses serveur et pairs `198.18.10.2` / `198.18.20.2`, profils et direction `?`. Enregistrer pare-feu effectif et état précédent ; aucune règle ou ouverture ne découle de ce manifeste.
- Commande serveur à renseigner avec chemins autorisés : `kvp-server-lab.exe 198.18.10.1:<port> <server.der> <server.key.der> <ca.der> <policy.json> <policy.sig> <public.bin> --second-listen 198.18.20.1:<port>`. Définir `KVPN_LAB_ALLOWED_PEERS=198.18.10.2,198.18.20.2`, `KVPN_LAB_POLICY_ORGANIZATION`, `KVPN_LAB_POLICY_STATE`, `KVPN_LAB_POLICY_JOURNAL_KEY` ; si contrôle activé, définir aussi les trois variables `KVPN_LAB_CONTROL_*` avec jeton protégé. Ne pas enregistrer la valeur du jeton.
- Après démarrage autorisé : vérifier le chemin, hash et PID du processus ; deux sockets UDP exactes par PID, aucune écoute wildcard, absence d'autre listener Kermaria ; consigner commandes de contrôle, heure et résultat. Échec d'un bind ou de l'anti-rejeu = arrêt de la campagne.
- Le témoin local [Observe-Server-LAB.ps1](Observe-Server-LAB.ps1) est préparé pour cet instantané côté serveur. Il refuse tout relevé sans `-LabOnly LAB_ONLY`, référence déclarée de provisionnement autorisé, PID et port ; il ne lance aucun processus ni connexion et ne transfère aucun fichier. Il vérifie le nom de l'invité, le hash du fichier actuellement sur disque, les IP et les deux sockets du PID ; il ne démontre ni le contenu effectivement chargé en mémoire, ni l'UUID Hyper-V, ni une autorisation indépendante, ni l'absence d'un autre processus. Ces contrôles restent à effectuer séparément. Aucune exécution en VM n'a été faite.

## Plan de recette et retour arrière

1. Autorisation de la voie de provisionnement et référence de décision `?` ; attestation de la préparation par rôle, hashes indépendants, ACL, validité TLS/CRL et politique, puis contrôle des filtres et de l'absence de chemin direct A/B. Aucune clé ni configuration n'est transférée par ce plan.
2. Démarrer le seul serveur approuvé ; observer les deux sockets. Démarrer les deux clients de recette dans leurs VM par la voie d'exécution explicitement autorisée, en même temps. Corréler sessions distinctes, admission KVP3 et trames synthétiques A→B/B→A à l'aide des journaux et marqueurs non secrets.
3. Campagnes distinctes et bornées : certificat invalide/étranger et organisation/hub erronés refusés ; MAC usurpée refusée côté serveur et aucune livraison ; politique signée sans ACL deny-by-default et absence de réception ; révocation signée par révision supérieure, fermeture et refus de reconnexion ; anti-rejeu d'ancienne révision refusé. Les délais d'absence de réception ne prouvent que l'absence durant la fenêtre observée. Ne pas modifier une politique ni son journal sans procédure autorisée.
4. Arrêt contrôlé, fin du PID exact, disparition des deux sockets puis contrôle de réaffectation si autorisé. Conserver sorties, horodatages, identifiants de session et hashes de preuves sans secrets. Aucun résultat synthétique ne démontre le tunnel NDIS.
5. Retour arrière : relever avant intervention processus/services et chemins existants, règles pare-feu exactes et certificats déjà présents ; retirer uniquement les objets créés pour ce run par leurs identifiants exacts `?`, restaurer les valeurs préalables `?` et comparer l'inventaire. Préserver journaux anti-rejeu et état initial ; aucun effacement de journal pour contourner une révision. Pour tout checkpoint, identifier la VM et l'UUID exacts et obtenir l'autorisation requise avant restauration. État final à vérifier `?`.

Le binaire récent, les fixtures et les filtres n'ont pas été livrés ; aucun essai QUIC inter-VM ni rollback n'est prouvé par ce manifeste.
