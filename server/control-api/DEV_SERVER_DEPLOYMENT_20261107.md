# Console DEV sur KVP-P10-SERVER — 7 novembre 2026

## Déploiement observé

La VM DEV `KVP-P10-SERVER`, UUID Hyper-V `c31f4734-7a60-4851-8925-a4c70175a0e1`, est en fonctionnement sur deux commutateurs privés et ne possède aucune route IPv4 par défaut. L'identité Windows invitée relevée est `WIN-A23GHFAEL9P`, UUID SMBIOS `9B9A23B5-64C5-49E3-A6F1-98AAF2501350`. Ces deux UUID désignent des objets différents. Avant installation, aucun service `Kermaria*`, aucune écoute sur 5088 ou 5173 et aucun répertoire cible n'ont été relevés.

L'API et la console ont été publiées en autonome Windows x64 depuis le commit source `164bf36a95795c9684c82129e9f35f7feafddaf0`. L'archive transférée par PowerShell Direct a été vérifiée dans la VM : SHA-256 `ccbb2533c384365b5907219fbbc87dc531fc2910053031844d1dfc1fb876fc30`. Le manifeste local `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-admin-service-dev-20261107\manifest.json` décrit les fichiers publiés. Aucun fichier d'artefact n'a été déposé sur l'hôte Hyper-V.

Le service SCM `KermariaVpnControlApiLab` est en cours d'exécution sous LocalSystem, en démarrage **manuel**, avec l'exécutable `C:\LAB_ONLY\KermariaVPN\RC2Admin\releases\15e8989\api\Kermaria.ControlApi.exe --service-lab`. L'archive de cette mise à niveau a pour SHA-256 `42bbba319d357cc5168d5f271c2022116118ccf63a966e0eda12ad631310b431` ; elle a été vérifiée dans l'invité. La console est accessible depuis la VM à `http://127.0.0.1:5088/` ; l'écoute a été vérifiée comme unique sur cette adresse et liée au PID du service. Aucune exposition publique n'est configurée.

La configuration et les jetons LAB_ONLY sont dans `%ProgramData%\KermariaVPN\DEV\ControlApi\service.json`, protégés par ACL SYSTEM/Administrateurs ; le journal est dans son sous-répertoire `audit`. Les jetons ne figurent ni dans ce rapport ni dans Git. Pour se connecter depuis une session locale autorisée de la VM, un administrateur peut récupérer le jeton du rôle voulu dans ce fichier protégé, sans le transmettre par chat. Le magasin de mises à jour est **désactivé** : aucune ancre ECDSA de catalogue/paquet n'est encore provisionnée.

## Vérifications natives et retour arrière

Depuis la VM : page HTTP `200`, API anonyme `401`, rôles admin et auditeur confirmés, connexion de session navigateur `200`, mutation sans CSRF `403`, même chemin avec CSRF valide et stockage fermé `503`. Le journal contient le refus CSRF et ne contient aucun des deux jetons. Ce sont des essais HTTP locaux ; aucun navigateur graphique ni client mTLS distant n'a été qualifié.

L'arrêt du service a été suivi de la disparition de l'écoute sur 5088 ; le service a ensuite été redémarré et l'accès authentifié revérifié. Ce contrôle démontre le retour à un état réseau inactif, puis la reprise. Il ne démontre pas la suppression de l'entrée SCM ni la restauration complète de la VM. Pour arrêter la console, arrêter puis désactiver uniquement `KermariaVpnControlApiLab`, vérifier l'absence d'écoute sur 5088 et conserver configuration, journaux et artefacts pour audit. Toute suppression ultérieure d'entrée SCM ou restauration de VM exige un inventaire et une procédure distincts ; ne pas restaurer les données anti-rejeu sans réconciliation.

## Limites

Aucun catalogue ni paquet n'a été publié sur la VM. Le stockage est fermé, le certificat de code LAB_ONLY et son pin ne sont pas qualifiés dans la VM serveur, les cibles ne sont pas vérifiées pour publication, et aucun ordre ou résultat client réel n'a été échangé. La console est donc déployée pour supervision et préparation ; la distribution et l'installation automatiques ne sont pas opérationnelles. Les commits postérieurs au commit publié ne sont pas présents dans cette installation.

## Qualification Authenticode ciblée

Le MSI intégré `1687caf3a07d8b34fb5806b06f0fa91755f449e52c78f5a472970ad2725fdc85` a été copié par PowerShell Direct dans `C:\LAB_ONLY\KermariaVPN\RC2Admin\qualification` et son empreinte vérifiée dans la VM. Avant confiance LAB_ONLY, Windows renvoyait `UnknownError` pour la chaîne non approuvée. Le certificat public de signature de code `a3f564ac1df733c5e34028893c20a2e70bb252535ee9d94e64573ad9606219a6`, distinct de la CA VPN et sans clé privée, a ensuite été ajouté uniquement aux magasins `LocalMachine\Root` et `LocalMachine\TrustedPublisher` de cette VM ; son absence préalable a été vérifiée.

Après ajout, `Get-AuthenticodeSignature` indique `Valid` sur le MSI et sur une copie `.bin` de même empreinte. La construction de chaîne avec usage signature de code, révocation `Online` et exclusion de la racine réussit. Le vérificateur serveur du commit `15e8989` a accepté le bon pin et refusé un pin différent sur cette copie. Cette vérification a été exécutée comme diagnostic local ; le service SCM en cours exécute désormais `15e8989`. Le certificat de test étant auto-signé et racine de la chaîne, ces essais ne démontrent pas la révocation d'une autorité ni la disponibilité d'une CRL. Aucun MSI n'a été installé ni publié par cette opération.

Retour arrière de confiance : après vérification qu'aucun autre essai n'utilise ce certificat, retirer uniquement ce certificat public correspondant au SHA-256 ci-dessus des deux magasins de **cette VM**, puis vérifier son absence et le retour à une chaîne non approuvée. Conserver les fichiers et journaux d'essai. Cette suppression n'a pas été exécutée ; les deux entrées de confiance LAB_ONLY sont actuellement présentes.

Un outil de signature de métadonnées a été copié séparément dans le répertoire DEV protégé ; il n’a pas été exécuté et aucune clé de signature de métadonnées ni autorité VPN n’a été créée. Le stockage reste désactivé et le listener machine n’est pas configuré.
