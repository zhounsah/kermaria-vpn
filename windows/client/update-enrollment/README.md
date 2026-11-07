# Enrôlement updater Windows — LAB_ONLY

Composant autonome, expérimental, basé sur la branche d'intégration RC2. Il ne modifie ni l'agent VPN, ni la configuration de l'updater, ni les VM ; il ne construit aucun MSI. Il requiert Windows et des droits permettant la création d'une clé CNG machine et l'écriture dans `LocalMachine\My`. Il peut être publié en `win-x64` autonome depuis un hôte doté du SDK .NET 10, puis déployé par une procédure autorisée ; aucune installation de .NET 10 dans le clone n'est alors requise. Le MSI updater 0.1.7 utilise `LocalSystem` : l'accès effectif de ce compte à la clé et le fonctionnement sur la cible restent à qualifier.

## Procédure sur une machine de laboratoire autorisée

1. Obtenir auprès de l'autorité habilitée l'empreinte SHA-256 de sa racine officielle par un canal indépendant. Installer les ancres et intermédiaires de confiance nécessaires selon la politique locale ; cet outil ne les installe pas. La racine doit être approuvée par Windows et correspondre exactement à l'empreinte fournie. Le choix de l'autorité et l'autorisation de l'identité restent de la responsabilité de l'opérateur.
2. Construire l'outil sur l'hôte DEV avec `dotnet publish Enrollment.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true`. Après transfert autorisé du binaire vérifié sur le clone, créer une identité avec un nom de clé unique (préfixe obligatoire `KermariaUpdate-LAB-`) et un fichier inexistant :

   `Enrollment.exe create org-lab client-1 KermariaUpdate-LAB-client-1 C:\lab\client-1.csr.der`

   La clé ECDSA P-256 est persistée dans le fournisseur logiciel CNG machine, sans politique d'export. Le CSR PKCS#10 DER est signé avec cette clé et demande l'EKU Client Authentication et le SAN URI exact `urn:kermaria:update:LAB_ONLY:org-lab:client-1`. Transmettre le CSR à la CA autorisée suivant sa procédure. L'outil n'émet aucun certificat ni CA. Un échec après création peut laisser une clé et/ou un fichier vide : arrêter, inventorier et décider manuellement de leur sort ; aucune suppression automatique ni remplacement n'est effectué.
3. Recevoir le certificat client DER de cette CA, conserver le CSR original, puis exécuter :

   `Enrollment.exe accept org-lab client-1 KermariaUpdate-LAB-client-1 C:\lab\client-1.csr.der C:\lab\client-1.cer <SHA256_RACINE_OFFICIELLE>`

   Le CSR est reparsé avec vérification de sa signature ; ses usages et son URI ainsi que sa clé sont comparés à la clé CNG. Le certificat doit porter uniquement l'EKU Client Authentication et exactement un SAN contenant une seule URI correspondant à l'identité. Sa clé publique doit correspondre au CSR ; un certificat de CA ou un usage de clé excluant la signature est refusé. La chaîne est vérifiée par Windows, avec confiance système, usage client TLS, révocation en ligne pour tous les éléments sauf la racine et aucune tolérance d'erreur. Toute révocation indisponible échoue. L'empreinte de la racine de la chaîne est comparée à celle fournie. Les intermédiaires doivent être disponibles auprès de Windows. Aucun contournement de révocation n'est prévu.

   Après validation seulement, le certificat est associé à la clé et ajouté à `LocalMachine\My`. Un certificat déjà présent est refusé, sans remplacement ; si une interruption survient pendant l'ajout, vérifier manuellement le magasin avant toute reprise. L'outil affiche des paramètres publics JSON : organisation, identifiant, empreinte SHA-256 du certificat, magasin, empreinte racine et nom de clé ; aucun secret n'est affiché. L'empreinte client correspond au champ `clientCertificateSha256` de `update-config.json` et `clientId` doit être identique. `organization` correspond à `update-pipeline.json`. Ce JSON est un relevé public, pas un fichier de configuration complet.

Les paramètres restants (`origin`, `endpoint`, empreinte du signataire de code distinct, clés publiques de métadonnées, paquet et catalogue, intervalle), l'inscription serveur de l'empreinte, les ACL des répertoires/fichiers et l'initialisation des journaux doivent être fournis et validés séparément selon les contrats de l'updater. Ne pas utiliser l'identité Code Signing comme identité mTLS. L'outil ne démarre aucun service et ne vérifie pas l'autorisation serveur ni l'accès à la clé sous le compte du service. L'updater dispose de ses propres contrôles au démarrage ; leur présence ne constitue pas une preuve d'intégration.

## Tests et limites

`dotnet run --project tests/Enrollment.Tests.csproj -c Release` utilise des clés et certificats autosignés éphémères en mémoire pour les contrôles locaux ; ils ne sont ni enregistrés, ni émis pour un usage opérationnel. Ces tests ne valident ni la création d'une clé machine, ni le magasin Windows, ni les ACL LocalSystem, ni une CA officielle/CRL, ni le mTLS ou l'updater 0.1.7 en exécution. La compilation et les tests ne sont pas une preuve de qualification native. Aucun certificat officiel n'a été émis ou installé dans le cadre de ce travail.
