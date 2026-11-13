# MAC configurable par carte VPN - 11 novembre 2026

## Choix et format
- Le champ mac_hex (optionnel) est configure par carte dans le document ManagedAdapter.
- Format canonique : 12 chiffres hexadecimaux majuscules, sans separateur ; le Web normalise les deux-points et tirets.
- Acceptees : 00FF4BE5D8FC, 021122334455, AC123456789A.
- Refusees : MAC nulle, multicast, broadcast et doublon dans le meme poste. Le prefixe 02 nest pas impose.
- Sans mac_hex, la propriete est omise du JSON pour conserver la compatibilite avec les anciennes configurations.
- La MAC devient immuable pour un ID et une generation de carte deja publies : recreer la carte pour modifier cette identite.

## Validation au poste
- Les composants KVP3, le codec L3 et les droits reseau acceptent une MAC unicast non nulle, qu elle soit locale ou globalement administree.
- Les rapprochements Ethernet L2 et Wintun L3 refusent de marquer disponible une carte dont la MAC observee ne correspond pas au choix explicite.
- Le rendu Web affiche MAC declaree et ne pretend pas que Windows a applique la valeur.
- Une MAC dans un profil ne modifie pas automatiquement la MAC du pilote Windows : le fournisseur doit supporter et appliquer cette configuration.

## Limites et securite
- Authentification mTLS et controles du hub sont obligatoires : une MAC seule ne prouve pas l identite.
- Unicite controlee dans chaque configuration ; les collisions inter-machines doivent encore etre traitees par autorite reseau.
- L ancien refus du controle de securite sur une commande de changement de MAC de la VM est respecte ; aucune tentative alternative de mutation.
- La recette native simultanee L2/L3 reste non validee. Aucune production HOME.BZH modifiee.

## Resultats verifiables sur RDC-07
- Agent Windows, API de controle et client : builds Release sans erreur ni avertissement.
- Suite MacSelectionTests : 30 controles PASS sur les contrats, codec, profils, JSON, immutabilite et doublons.
- NetworkAccess.Tests : PASS.
- TAP/QUIC : 15 controles PASS en memoire ; L3 Wintun tests sur doubles : PASS.
- Tests ManagedAdapters executes depuis une sortie isolee : PASS.
- Interface Web TypeScript/Vite : build PASS ; tests Web : 49/49 PASS.

## Conclusion de qualification
- La MAC definie par l utilisateur est transporte dans le document de configuration et comparee avec le binding reel observe.
- La possibilite de faire appliquer une nouvelle adresse physique par le pilote Windows reste a qualifier separement.
- Aucune instruction de changement de MAC sur les VM reessayee apres le refus precedent.
- Ne pas assimiler le choix de MAC au deploiement, ni a une connexion KVP3 native qualifiee.

## Correction des validations du pilote NDIS - 11 novembre 2026, 19 h (Europe/Paris)
- identity_policy_lab.c accepte maintenant toute MAC unicast non nulle. La generation automatique conserve une MAC locale commencant par 02 par defaut.
- kvp_instance_registry_lab.c rejette les MAC nulles et multicast ainsi que les doublons de registre, et accepte les autres unicast.
- ndis_attributes_lab.c annonce au noyau une MAC explicite valide sans imposer le bit U/L.
- ndis_oid_lab.c permet la MAC choisie pour les OID CURRENT/PERMANENT_ADDRESS.
- Les tests C verifient 00FF4BE5D8FC, 0xAC, les refus des MAC nulles/multicast et les collisions.
- Test automatique : windows/driver/tests/test_models.sh execute avec WSL Ubuntu-26.04 et GCC 15.2, 16 tests PASS, code retour 0.
- Les compilations et controles precedents des contrats .NET et de la Web UI restent distincts de cette qualification noyau.
- La lecture du script de compilation dans la VM WDK a ete refusee par les controles de la plateforme. Aucune nouvelle compilation WDK ni signature Microsoft ne sont revendiquees.
- Le miniport de la VM de qualification est une version deja chargee (0.8.0.0) en TESTSIGNING. Il NA PAS ete reconstruit ni remplace par les fichiers modifies ici.
- Secure Boot est actuellement desactive sur cette VM de laboratoire, avec une session administrateur active. Aucune modification ou redemarrage effectue.
- La 0.8 reste NO-GO pour un chargement normal Windows / Secure Boot et pour la recette Ethernet native L2-L3 simultanee.
