# Service Windows ControlApi — préparation DEV

Cette tranche fournit une entrée SCM LAB_ONLY, sans installer ni démarrer de service. Le nom SCM prévu est `KermariaVpnControlApiLab` ; l'exécutable publié est `Kermaria.ControlApi.exe --service-lab`. Le mode refuse une invocation hors SCM et exige le compte `LocalSystem`. Il utilise `Microsoft.Extensions.Hosting.WindowsServices` 10.0.14 et `AddWindowsService` pour la durée de vie SCM ; le répertoire de contenu est celui de l'exécutable. Voir la [documentation Microsoft sur l'hébergement ASP.NET Core en service Windows](https://learn.microsoft.com/aspnet/core/host-and-deploy/windows-service?view=aspnetcore-10.0).

## Configuration et secrets

Avant tout essai dans une VM DEV identifiée et isolée, provisionner `%ProgramData%\KermariaVPN\DEV\ControlApi` et son sous-répertoire `audit`, ainsi que `service.json`, avec des propriétaires et ACL conformes aux contrôles `UpdateStorageProtection` : propriétaire SYSTEM ou Administrateurs intégrés, aucun droit de modification non fiable et aucun reparse point. `service.json` refuse en outre toute règle autorisant une autre identité à lire son contenu. Les fichiers et les ancêtres sont contrôlés. Le fichier contient les jetons **en clair**, protégés uniquement par les ACL : les sauvegardes et copies doivent préserver leur confidentialité. Ne pas les placer dans Git, les arguments, l'environnement du service, les captures ou les journaux. Leur rotation exige une mise à jour protégée du fichier puis un redémarrage contrôlé ; le processus garde la configuration lue au démarrage.

Forme de la configuration, avec valeurs à fournir par une procédure sûre :

```json
{"schema":"kermaria-control-service-v1","mode":"LAB_ONLY","organization":"org-lab","port":5088,"adminToken":"<JETON_ADMIN_BASE64>","auditorToken":"<JETON_AUDITEUR_BASE64>","webOrigin":"http://127.0.0.1:5088","enginePort":null,"engineToken":"","controlToken":"","enableUpdateStore":false,"machine":null}
```

Les champs sont obligatoires, y compris `machine` et `enginePort` lorsqu'ils valent `null`. L'organisation et les jetons sont vérifiés par les règles existantes, le port doit être non nul, les champs inconnus ou dupliqués sont refusés. Pour raccorder le moteur ou le listener machine mTLS, fournir explicitement leurs paramètres LAB_ONLY valides dans ce fichier et qualifier leur identité ; aucune valeur n'est reprise des variables d'environnement. `enableUpdateStore: true` ouvre seulement un stockage déjà configuré et initialisé selon [DEMARRAGE_UPDATE_LAB.md](DEMARRAGE_UPDATE_LAB.md) ; le service ne l'initialise pas.

Le journal est fixé à `%ProgramData%\KermariaVPN\DEV\ControlApi\audit\api-audit.jsonl`. Le répertoire et le fichier protégé doivent préexister ; le contrôle des ACL est répété à chaque écriture et une erreur ferme l'audit. La configuration du service est lue une fois : elle n'est pas rechargée à chaud. Le mode console existant demeure distinct et utilise sa configuration de laboratoire habituelle. L'écoute d'administration reste limitée à `127.0.0.1` ; la console statique doit être présente dans le `wwwroot` publié.

## Qualification et retour arrière ciblé

Construire un répertoire publié `win-x64` complet, avec runtime ASP.NET Core 10 installé ou publication autonome, puis figer manifeste et SHA-256. Avant pose, confirmer identité de la VM et réseau privé, disponibilité des ports, identité du compte, ACL, espace disque, emplacement et sauvegarde des journaux et éventuels composants déjà présents. Protéger également le répertoire publié et la configuration SCM contre l'écriture d'utilisateurs non autorisés. L'installateur RC1 ne configure pas ce service.

Pour une future VM de qualification uniquement, le principe d'enregistrement est un service `own`, en démarrage manuel, dont la commande pointe vers le chemin absolu cité du binaire suivi de `--service-lab`, avec le compte LocalSystem. Vérifier le chemin exact, les droits SCM, l'état du service et les empreintes avant toute création. Aucun script d'installation ou de suppression n'est fourni ici.

Pour le retour arrière, arrêter uniquement `KermariaVpnControlApiLab` après avoir relevé son état, conserver les journaux et configurations, puis restaurer les seuls binaires et paramètres précédemment inventoriés et vérifiés. Ne supprimer une entrée SCM que si sa propriété et son chemin correspondent à cette installation. Vérifier ensuite l'arrêt, les écouteurs et l'état antérieur. Ne pas restaurer ou recréer le stockage anti-rejeu sans procédure de réconciliation ; un retour arrière de VM complète peut aussi effacer d'autres travaux.

## Validation et limites

Le build et les tests locaux vérifient notamment validation de configuration, refus des ACL et fermeture de l'audit sur perte de protection. Une invocation `--service-lab` hors SCM est refusée. Une erreur pendant le démarrage ou l'exécution du mode service produit un code de sortie non nul sans détails de configuration ; l'enregistrement d'un événement diagnostique n'est pas garanti. Les tests positifs d'ACL utilisent des doubles ; aucun enregistrement, démarrage, arrêt ou reprise **réels sous SCM** n'ont été exécutés, et aucune VM n'a été modifiée. La robustesse des dépendances Event Log, des comptes et de l'arrêt sous charge reste à qualifier en VM. La distribution de mises à jour et l'installation MSI restent fermées.
