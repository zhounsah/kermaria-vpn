# Demande de revue d'exécution PKI LAB_ONLY

**Décision demandée, non obtenue.** Réexaminer l'événement `call_826dc79af7e548669fde43a252ac1523` et statuer explicitement sur la nouvelle procédure proposée. L'autorisation utilisateur d'administration DEV demeure valable ; elle ne lève pas le contrôle d'exécution. `approval_policy=never` reste inchangé. Aucun opérateur PKI habilité ni autre procédure acceptée n'est actuellement confirmé.

## Événement et preuves originales

- Appel le 4 novembre 2026 à `20:18:18.618Z`, soit `21:18:18.618+01:00` à Paris ; rejet à `20:18:18.729Z`.
- Source : session `rollout-2026-11-04T19-59-37-01a1a7ee-5789-7b83-94ab-d2e69de404ca.jsonl`, appel ligne 2960, retour ligne 2962.
- [Commande exacte conservée comme texte](commande-refusee.ps1.txt), [réponse originale](refus-original.txt), [métadonnées et empreintes](evenement.json).
- Résultat : `CreateProcess ... Rejected ... blocked by policy`, avant création du processus. Aucun motif détaillé n'est fourni. Aucune exécution partielle n'est attestée pour cet appel.
- Le retour enregistré contient lui-même une troncature du message de commande ; il est conservé tel quel. La commande complète vient de l'entrée de l'appel, sans reconstruction de la partie tronquée du retour.
- La commande ne contient aucun secret littéral. Elle contient du code de génération de clés de test, pas des valeurs de clé ; les chemins et identifiants sont conservés pour revue.

## Différence de périmètre à examiner

| Ancienne commande refusée | Nouvelle procédure proposée pour décision |
|---|---|
| Une commande groupée : `MachineCaInit`, génération de deux clés RSA de test et de leurs CSR, `MachineCsrIssue`, assertions, puis nettoyage dans `finally` | Initialisation persistante dans un nouveau répertoire protégé ; CA/CRL uniquement pour l'updater ; émission séparée depuis les deux CSR déjà présentes ; installation contrôlée sur les deux VM |
| CSR de test `qual-lab` et `c2-lab`, organisation `lab-org` | Identité client réelle `org-lab` / UUID du clone et identité serveur IP `198.18.30.1` |
| Suppression de fichiers et répertoires de campagne par `Remove-Item` | Aucun nettoyage implicite, écrasement, suppression ou réinitialisation ; tout échec laisse l'état pour inspection |
| Création de nouvelles clés de test | Aucune création, exportation ou substitution des clés privées machine serveur/client |

La présence du nettoyage est une différence observable, **pas une cause démontrée du refus**. La nouvelle procédure n'est ni une levée automatique ni une méthode à exécuter en remplacement du refus sans décision officielle.

## Cibles exactes

| Rôle | VM et UUID | Identité autorisée |
|---|---|---|
| Serveur DEV | `KVP-P10-SERVER`, `c31f4734-7a60-4851-8925-a4c70175a0e1` | SAN IP unique `198.18.30.1`, EKU Server Authentication |
| Clone DEV | `KVP-RC2-MSI-QUAL-CLONE-20261107`, `a7dc1752-04e2-4854-9e35-e293e7ba4345` | SAN URI unique `urn:kermaria:update:LAB_ONLY:org-lab:a7dc1752-04e2-4854-9e35-e293e7ba4345`, EKU Client Authentication |

Les deux CSR publiques, sans clé privée, sont conservées sous `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-updater-csr-20261107` :

- Serveur `server-198.18.30.1.req`, SHA-256 `9BFE758A425A793A96FEB4294217D1039DCE231244B061C2DA34827855E80191`.
- Clone `clone-a7dc1752.csr.der`, SHA-256 `AC9B3601F1CAE3CD8518A4D60238630988196A4B3C18390DD8E10CC94C9A1AA0`.
- Demande déjà enregistrée : `d2e3b737-f5aa-405d-8841-8064c8b9bb7f`, état `pending`.

Le sous-répertoire [csr](csr/csr-manifest.json) de ce dossier contient une copie de ces seules entrées publiques, vérifiée contre les empreintes ci-dessus. Les fichiers d'origine et les clés des VM n'ont pas été modifiés.

Les clés privées P-256 restent dans leur magasin CNG machine d'origine, non exportables. La clé privée de la nouvelle CA est un objet distinct : sa persistance proposée est un PKCS#8 chiffré hors Git sous ACL protégées, mot de passe aléatoire enveloppé par DPAPI. Elle ne doit pas être présentée comme une clé CA matériellement non exportable.

## Décision ciblée attendue

1. Autoriser ou refuser l'initialisation persistante CA/CRL LAB_ONLY dans un répertoire neuf, sans signataire de politique VPN supplémentaire.
2. Autoriser ou refuser la signature exclusive des deux CSR épinglées ci-dessus, après preuve de possession, validation du profil, de l'organisation et de la machine.
3. Confirmer l'origine approuvée du pin de racine et une destination CRL LAB accessible aux deux VM. Une URL inscrite dans un certificat ne prouve pas la publication ni l'accessibilité de la CRL. Le démarrage d'un nouveau service de publication CRL exige son propre périmètre accepté ; il n'est pas implicitement autorisé ici.
4. Autoriser ou refuser l'installation des certificats publics et de la confiance strictement sur les deux VM, liaison aux clés existantes, vérification sous LocalSystem et révocation en ligne.

La décision doit nommer la procédure, sa révision/empreinte, les cibles, l'identité d'exécution habilitée et les limites retenues. Ce dossier ne prévoit aucune mutation AD CS de production, aucune CA de production, aucune publication MSI ou Web et aucune activation automatique du listener mTLS. Ces étapes conservent leurs contrôles propres.

## Effets, risques et retour arrière

Les [commandes d'émission proposées](emission-proposee.ps1.txt) et les [commandes d'installation proposées](installation-proposee.ps1.txt) sont conservées en texte non exécutable. Les blocs d'installation appartiennent à des contextes distincts, explicitement nommés ; ils ne forment pas un script à lancer intégralement. Le pin de CA et celui du certificat client restent des entrées publiques à fournir après émission et approbation indépendantes, pas des secrets expurgés ni des valeurs inventées. Le transfert public proposé doit renommer `issued-server.der` / `issued-client.der` en `server.der` / `client.der` aux destinations indiquées et comparer les empreintes approuvées avant toute acceptation.

Le profil proposé est `Initialize-LabAuthority.ps1 -Purpose UpdateMtls`, puis `Invoke-LabEnrollment.ps1 -Operation issue-updater`. Contrairement au mode historique par défaut, `UpdateMtls` ne crée pas de signataire Ed25519 et crée une CRL initiale. Les anciens sous-commandes d'émission RSA restent distinctes. Le validateur updater impose la signature P-256/SHA-256 de la CSR, son empreinte brute avant décodage, le sujet approuvé, SAN/EKU exacts et une liste fermée d'extensions. Le serveur accepte la CSR PEM Windows d'origine avec KU signature seule et SKI correspondant à sa clé publique ; les attributs Microsoft ne sont pas recopiés dans le certificat.

Les deux vraies CSR ont été vérifiées par `validate-updater`, sans CA, sans mot de passe et sans émission : deux codes de sortie `0`, empreintes inchangées. La suite locale compte 32 tests, dont deux ignorés, sans échec ; les signatures de certificats testées portent exclusivement sur des CSR synthétiques éphémères. La syntaxe des wrappers PowerShell a été vérifiée. Ces résultats ne qualifient pas l'exécution native du nouvel initialiseur persistant, l'installation Windows, la révocation en ligne ou l'accès LocalSystem aux futurs certificats. Les [empreintes des sources proposées](source-manifest.json) figent les fichiers à soumettre à la décision.

L'initialisation crée une CA de laboratoire à durée bornée et une CRL, puis l'émission produit seulement des certificats publics. L'installation ajoute de la confiance et des certificats précis sur les deux VM : une mauvaise racine, un SAN erroné, une CRL indisponible, une association à une autre clé ou un accès LocalSystem insuffisant doivent empêcher la suite.

Avant installation, relever les empreintes et magasins concernés, sauvegarder les seules configurations modifiées sous ACL protégées et vérifier les signatures/chaînes. Après installation, vérifier les empreintes, la correspondance CSR/clé/certificat, les EKU, SAN et dates, puis la chaîne Windows avec révocation en ligne et la possession de la clé sous `S-1-5-18`. Aucune tolérance TLS ou révocation n'est prévue.

En cas d'échec, conserver la CA, la CRL, les journaux et les clés existantes pour inspection. Restaurer uniquement les configurations sauvegardées, maintenir la distribution fermée et retirer une entrée de certificat/confiance seulement après preuve qu'elle vient de cette opération et qu'aucun autre usage ne la requiert. Ne jamais restaurer les journaux ou compteurs anti-rejeu par copie ancienne. La suppression de fichiers PKI, le nettoyage automatique et la régénération des clés machine ne font pas partie de la procédure.

## État

Revue préparée ; aucune soumission à un opérateur externe ni décision officielle n'est attestée. Aucun certificat de campagne n'est émis ou installé par la préparation du dossier. Les essais de code éventuels utilisent exclusivement des identités éphémères de banc ; ils ne valident pas l'émission native, l'enrôlement approuvé ou GO 1.
