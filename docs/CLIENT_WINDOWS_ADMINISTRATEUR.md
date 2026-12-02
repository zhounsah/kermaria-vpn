# Installer et administrer le client SSL-VPN Windows

## Préparer le serveur et le profil

Installez le candidat serveur sur un Windows de recette isolé. Dans l’assistant de la console, configurez l’administration et une écoute TLS/TCP libre. Installez explicitement le moteur depuis le parcours prévu. Créez ensuite le hub, ses groupes, ses droits par mode et ses règles réseau. Configurez le pont Ethernet uniquement lorsqu’une interface et le réseau à raccorder ont été approuvés. Pour L2, vérifiez le pilote TAP-Windows6 et la présence du DHCP attendu. Pour L3, définissez le plan IP, les routes et ACL à publier vers le client Wintun.

Configurez le type d’authentification du compte. Le compte Password standard utilise identifiant et mot de passe. Selon le type choisi, configurez l’annuaire et les droits des groupes, le certificat client ou l’association du mot de passe et du certificat. Vérifiez le nom, la chaîne et, lorsque requise, la révocation du certificat serveur. Publiez les droits et relevez la révision effectivement chargée par le moteur. Exportez le profil depuis la console et distribuez-le par un canal administré.

## Préparer le poste

Installez le MSI x64 en tant qu’administrateur. Pour une installation vierge, choisissez explicitement les composants et les comptes Windows qui auront accès au service. Dans le client, ouvrez **Mode avancé**, puis **Importer une connexion VPN**. Validez la destination, le hub et la confiance du fichier affichés par l’assistant. L’import d’un profil commercial exige une élévation locale. Vérifiez ensuite la connexion avec le compte standard prévu pour l’utilisation quotidienne. Sur un poste administré, distribuez le profil et l’autorisation Windows avant de verrouiller l’interface.

## Politique machine

Le service lit `%ProgramData%\KermariaVPN\Client\service-runtime.json` depuis le stockage client protégé. Les propriétés suivantes peuvent être définies par l’administrateur.

| Propriété | Effet |
|---|---|
| `presentationPolicy.allowAdvanced` | `false` impose le mode simple et refuse les opérations avancées soumises à la politique. |
| `advancedRequiresAdministrator` | `true` protège le mode avancé selon le jeton Windows de l’appelant lorsque `allowAdvanced` vaut `true`. |
| `presentationPolicy.forcedProfileId` | Identifiant du profil autorisé pour les nouvelles connexions. Si la stratégie Always On signée utilise un profil géré, faire correspondre les identifiants. |
| `presentationPolicy.allowDisconnect` | `false` empêche la déconnexion manuelle et les opérations locales de suspension ou de remplacement de session. |
| `presentationPolicy.allowProfileChanges` | `false` bloque les mutations de profil effectuées par le canal local, notamment l’import, l’affectation et la création directe. |
| `startupProfileId`, `reconnect`, `maximumRetries` | Paramètres existants du démarrage et de la reprise du service local. Le profil de démarrage doit être compatible avec le mode machine et, s’il est imposé, avoir le même identifiant. |

```json
{
  "schema": "kermaria-service-runtime-v1",
  "presentationPolicy": {
    "allowAdvanced": false,
    "allowDisconnect": false,
    "allowProfileChanges": false
  }
}
```

Le fichier ci-dessus est un exemple documentaire. Ajoutez `forcedProfileId` uniquement après avoir mis à disposition le profil correspondant. L’absence de fichier conserve les valeurs par défaut. Un fichier inaccessible ou invalide bloque les commandes soumises à la politique jusqu’à une lecture valide. Pour un tunnel local déjà établi, appliquez les retraits de droits côté serveur et vérifiez la coupure effective.

Une distribution par GPO ou MDM peut utiliser un script ordinateur exécuté en contexte système, après le MSI et le provisionnement des profils. Déposez le nouveau fichier dans le répertoire client protégé, vérifiez son ACL et sa syntaxe, puis remplacez le fichier final par renommage atomique sur le même volume. Conservez une copie sécurisée pour le retour arrière et contrôlez les refus dans une session utilisateur standard. La distribution via ces outils d’entreprise et l’Always On avant ouverture de session restent à qualifier. Le parcours Always On administré utilise sa politique signée et son autorité d’attestation. Le fichier local ne met pas à lui seul ces composants en service.

La désinstallation du paquet machine relève d’un administrateur. Vérifiez les règles de maintenance et les autorisations avec le parc concerné. Sur un client neuf, le service de mise à jour est désactivé dans le candidat de recette et son fonctionnement reste à qualifier.

## Vérifier la connexion

Pour la recette, relevez les versions MSI et les versions Windows installées, l’identité serveur validée, le transport TLS 1.3/TCP et la révision du moteur. Faites circuler du trafic dans les deux sens et notez les flux autorisés et refusés pour chaque mode. Mesurez la coupure après révocation et la reprise après interruption. Après déconnexion, comparez les interfaces, routes et DNS à l’inventaire initial. Les [critères de recette](context/ACCEPTANCE_TESTS.md) décrivent les autres preuves attendues.
