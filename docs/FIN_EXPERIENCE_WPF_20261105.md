# Finition de l'expérience Windows WPF — 5 novembre 2026

## Livraison

Branche isolée `codex/wpf-ux-native-20261105`, issue du commit intégré `f7860b1`. Le commit `1c75516` modifie le client WPF existant, sans changement du service, du pilote ou du contrat IPC. Le binaire autonome Release est dans `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\wpf-ux-native-20261105\package-1c75516\Kermaria.Client.exe`. Le dossier entier est nécessaire pour l'exécuter. L'assembly donne la version informative `1.0.0+1c75516d46bd0ddda5e2c863106b641eafbc31e2` ; les SHA-256 de l'exe et de la DLL sont respectivement `7D3A1083AA2932BA6A3A0A2AF6FBB0B8AE60981D10BA13099F95CBF2EC65A37D` et `E565F5BFF8A8A2133C1C5798BA3CFAFF88B913AD953F492A674EFC6E3F67E588`. Le client est explicitement `LAB_ONLY`.

Depuis la racine de ce worktree, la reproduction du build et des tests est :

```powershell
dotnet publish windows/client/Kermaria.Client/Kermaria.Client.csproj -c Release -r win-x64 --self-contained true -warnaserror -o C:\LAB_ONLY\KermariaVpnWpfPublish
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release --no-restore
```

La publication Release autonome win-x64 et le build Release des tests avec `-warnaserror` ont réussi, code 0, zéro avertissement et zéro erreur. `dotnet test` ne lance pas cette suite, car le projet de tests est un exécutable ; la commande `dotnet run` ci-dessus a réussi, code 0, 42 lignes de sortie conservées dans le [journal](../lab/evidence/wpf-ux-20261105/client-tests-final.log). Un premier passage a échoué sur un pipe occupé par notre WPF local encore présent en zone de notification ; après sa fermeture, la suite a réussi. `git diff --check` est passé.

## Interface et comportement

Les sept pages partagent la barre de marque bleue, la navigation latérale, des cartes et boutons cohérents, ainsi que les ressources de couleur et de typographie. Le thème clair et sombre, la traduction français/anglais et la navigation par clavier ont été vérifiés dans la fenêtre locale. Les profils machine restent en lecture seule : les commandes d'administration absentes du service sont désactivées. La sélection manuelle d'un profil survit à l'actualisation et reste distincte du profil de la session active.

| Fonction | État vérifié |
| --- | --- |
| Ouverture sans service et sept pages | Fonctionnel localement ; état « Service indisponible », actions VPN désactivées, aucune donnée inventée. |
| Préférences locales | Langue et thème modifiés par l'interface ; enregistrement local observé. Fermeture et notifications ont des commandes, mais leur effet système complet n'a pas été requalifié ici. |
| Profils et état du service | Rendu natif sur C2 d'un profil autorisé expiré et de `Quarantine/revoke_unconfirmed`, via le WPF et l'IPC existants ; pas de capture des réponses IPC brutes. |
| Connecter/Déconnecter | Branchés au service existant. Une réponse `accepted` n'est jamais convertie seule en `Connected`. Cas de perte du `status` après `accepted` couvert par un test ViewModel. Nouveau cycle natif non exécuté. |
| Adaptateurs | Inventaire local en lecture seule ; aucun miniport positif dans l'environnement local. C2 confirme un miniport `Disconnected` au prévol, sans qualifier le tableau de la version finale. |
| Trafic, débits, latence, IP VPN, certificats, négociation TLS, politique, versions service/pilote | « Non disponible » quand l'IPC ne fournit pas une mesure vérifiable. Aucun secret affiché. |
| Ajouter, modifier, supprimer un profil machine ; multi-adaptateurs ; serveur secondaire ; reconnexion ; Always On | Indisponibles ou désactivés faute de commande autorisée et qualifiée côté service. |

## Captures

Captures **locales** de la publication finale, avec service absent : [vue d'ensemble](../lab/evidence/wpf-ux-20261105/01-overview-local.jpg), [profils](../lab/evidence/wpf-ux-20261105/02-profiles-local.jpg), [adaptateurs](../lab/evidence/wpf-ux-20261105/03-adapters-local.jpg), [sécurité](../lab/evidence/wpf-ux-20261105/04-security-local.jpg), [notifications](../lab/evidence/wpf-ux-20261105/05-notifications-local.jpg), [paramètres](../lab/evidence/wpf-ux-20261105/06-settings-local.jpg) et [à propos](../lab/evidence/wpf-ux-20261105/07-about-local.jpg). [Thème sombre](../lab/evidence/wpf-ux-20261105/08-overview-dark-local.jpg) et [anglais](../lab/evidence/wpf-ux-20261105/09-overview-dark-en-local.jpg) ont aussi été capturés. Ces images ne sont pas des preuves de VPN établi.

Sur **C2**, la [quarantaine](../lab/evidence/wpf-ux-20261105/c2-1c75516-overview.jpg), le [profil expiré](../lab/evidence/wpf-ux-20261105/c2-1c75516-profils.jpg) et la [version de l'assembly](../lab/evidence/wpf-ux-20261105/c2-1c75516-apropos.jpg) ont été capturés avec le paquet associé au commit `1c75516`. Le [premier paquet de validation](../lab/evidence/wpf-ux-20261105/rapport-relance-c2.md), antérieur aux derniers ajustements de style, a fourni les mêmes états. Les contrôles et limites exacts de la passe post-commit figurent dans le [rapport C2 final](../lab/evidence/wpf-ux-20261105/rapport-1c75516-c2.md). Aucune capture `Connected` ni `Disconnected` du nouveau client n'existe dans cette campagne.

## Condition bloquante du parcours VPN

Le prévol C2 constate un certificat client expiré depuis le 4 novembre 2026 à 20:14:01 UTC, une racine expirée vers le 5 novembre à 00:14:01 UTC, une politique expirée et le relais arrêté. Le service publie en outre `Quarantine/revoke_unconfirmed`, dont la cause n'est pas établie. Une opération CA antérieure a été refusée avant exécution par le contrôle de sécurité de l'outil ; elle n'a pas été relancée ni reformulée. Dans cet état, déclencher une connexion ne constituerait pas une validation fidèle du client. Le cycle demandé `Connecter → Connected → Déconnecter → Disconnected` et ses deux captures restent à faire après remise en état autorisée de la PKI/politique/relais et résolution de la quarantaine, toujours sur des VM DEV isolées.

La phase 10E reste suspendue. Aucune mutation de HOME.BZH en production, de SoftEther, des VLAN physiques, GPO ou de la configuration globale de l'hyperviseur n'a été faite pour cette finition.
