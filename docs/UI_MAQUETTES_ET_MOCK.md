# Kermaria VPN — comparaison maquettes et interfaces UI-MOCK

## Maquettes de référence
- `assets/maquette_kermaria_vpn_accueil.png` : accueil, profils, statistiques et adaptateurs.
- `assets/maquette_kermaria_vpn_sections_A.png` : connexions, détails d'une connexion, hubs, réseau, ACL, journaux, paramètres et administration.
- `assets/maquette_kermaria_vpn_sections_B.png` : variante avec navigation sombre, détails, tableaux et contrôles de démonstration.
- `server/web/design/admin-lab-concept.png` : référence visuelle de l'administration Web.

## Réalisé en mode UI-MOCK
- Client WPF : fenêtre dédiée `MockWindow.xaml`, huit sections (Accueil, Connexions, Hubs, Réseau, Règles d'accès, Journaux, Paramètres, Administration).
- Accueil : statut explicitement fictif, profil, serveur, hub, fausses statistiques et graphique, listes de profils et adaptateurs.
- Écrans de démonstration : listes de connexions, hubs et cartes réseau ; règles, événements et serveurs.
- Interactions : connecter/déconnecter un profil fictif, ajouter un profil/hub/une règle, vider le journal et modifier des préférences locales. Toutes restent en mémoire.
- Console Web : écrans Serveurs/HA, Identités, Politiques/ACL et Paramètres désormais remplis en UI-MOCK ; rôles administrateur et auditeur conservés.
- Encodage : réparation contrôlée et idempotente des chaînes source auparavant corrompues ; voir `scripts/repair-ui-encoding.ps1`.

## Écarts encore connus
- Ce n'est pas une reproduction pixel à pixel des trois maquettes : icônes, colonnes, graphiques et densité diffèrent encore.
- Les sous-onglets détaillés d'une connexion (Réseau, Authentification, Avancé), la vue avancée d'un hub et les notifications système ne sont pas encore reproduits complètement.
- Aucun vrai trafic, aucune télémétrie, aucun authentificateur Windows, aucune reconnexion ou bascule serveur n'est piloté par ces écrans.
- Le premier contrôle de démarrage WPF en environnement d'exécution non interactif a laissé le processus vivant, mais n'a pas permis de confirmer visuellement son MainWindowHandle. La compilation WPF Release isolée a réussi sans erreur ; prévoir une revue visuelle dans la session RDC-07.

## Validation et lancement
Voir `docs/TEST_INTERFACES_UI_MOCK.md`. L'interface Web requiert `?ui_mock=LAB_ONLY` et le client WPF `KVPN_UI_MOCK=LAB_ONLY`. Les vrais services et le pilote restent hors périmètre.
