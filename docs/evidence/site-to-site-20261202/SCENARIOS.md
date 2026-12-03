# Recette site-à-site — scénarios élémentaires

Référence de comptage : **50 scénarios** ci-dessous, numérotés durablement. Un `PASS` exige la preuve complète du scénario sur le candidat identifié : native pour les scénarios d'exécution, statique pour la vérification d'artefact Q14. `PARTIAL` indique une preuve limitée ; un résultat du MSI historique 1.0.54 ne qualifie pas le 1.0.56. Au 2 décembre : **3 PASS / 50**, soit **6 %** : deux scénarios natifs (N01 et Q02) et un contrôle statique d'artefact (Q14). **Aucun scénario VPN avec SA ou trafic n'est encore PASS**. Les fixtures Rust/C# et les compilations sont des preuves de composants, pas des PASS natifs de cette matrice. N/R signifie non réalisé.

Les observations du banc 1.0.54 sont documentées dans [SUIVI.md](SUIVI.md) et dans les fichiers privés `F:\KermariaVPN\VM\IPSEC-S2S-20261202` sur SRV-01. Le premier MSI LAB 1.0.56 est conservé sans installation ; le candidat corrigé build 02, issu de `68883ad4`, a pour SHA-256 `55E8BEF5A628AC00B0B3411BA2E0EC6CA8DE0B84D3EDA0B1009263F1841AAAC4`.

| ID | Scénario élémentaire | Verdict | Preuve et portée au 2 décembre |
|---|---|---|---|
| M01 | Établir une SA IKEv1 Windows | NOT RUN | N/R |
| M02 | Établir une SA IKEv2 Windows | NOT RUN | N/R ; code et fixtures `09a7eae3` |
| M03 | Authentifier un pair par PSK et établir la SA | NOT RUN | Brouillon PSK historique créé, aucune SA |
| M04 | Authentifier un pair par certificat valide | NOT RUN | N/R |
| M05 | Refuser un certificat expiré | NOT RUN | N/R |
| M06 | Refuser un certificat révoqué | NOT RUN | N/R |
| M07 | Observer l'installation et le retrait des protections WFP | NOT RUN | Prévol composant en cours |
| M08 | Charger et retirer un profil VICI sans toucher aux autres | PARTIAL | Fixtures locales `09a7eae3` ; preuve native en cours |
| M09 | Établir IPsec avec NAT-T | NOT RUN | N/R |
| M10 | Détecter un pair indisponible par DPD | NOT RUN | N/R |
| M11 | Renouveler une SA IKE/CHILD sans interruption indue | NOT RUN | N/R |
| M12 | Maintenir deux tunnels simultanés indépendants | NOT RUN | Migration préparatoire sur fixture, runtime absent |
| N01 | Isoler deux LAN et un WAN simulé | PASS | 2 décembre 21:17–21:19 UTC : trois commutateurs privés, deux passerelles et deux clients LAN distincts ; adresses et routes observées, aucune route par défaut sur clients, SSH épinglé, pas de ping inter-LAN sans démon. Preuves privées `lan-clients-created.json`, `lan-clients-observation.json`, `lan-baseline-before-ipsec.json` |
| N02 | Négocier Windows avec un pair Linux strongSwan | NOT RUN | SSH épinglé et strongSwan Linux actifs ; aucune négociation |
| N03 | Vérifier les sélecteurs exacts des deux pairs | NOT RUN | N/R |
| N04 | Transporter des paquets dans les deux sens entre LAN | NOT RUN | N/R |
| N05 | Comparer les paramètres documentés Livebox sur pair simulé | NOT RUN | Aucun changement de Livebox réelle |
| N06 | Couper le WAN simulé et observer la reconnexion | NOT RUN | N/R |
| N07 | Refuser le trafic hors sélecteurs et isoler les tunnels | NOT RUN | N/R |
| N08 | Vérifier MTU et fragmentation du trafic protégé | NOT RUN | N/R |
| A01 | Vérifier une installation neuve sans tunnel ni objet métier | PARTIAL | MSI historique 1.0.54 : révision 0, zéro organisation/hub ; candidat N/R |
| A02 | Créer et authentifier l'administrateur local | PARTIAL | Assistant et API 1.0.54 observés ; candidat N/R |
| A03 | Créer un brouillon site-à-site par l'API | PARTIAL | MSI 1.0.54 : révision 1 et hash relus ; candidat N/R |
| A04 | Modifier un brouillon avec contrôle de révision | NOT RUN | N/R |
| A05 | Supprimer un brouillon | NOT RUN | N/R |
| A06 | Activer un tunnel explicitement autorisé | NOT RUN | Publication signée de fixture créée ; application non confirmée |
| A07 | Désactiver un tunnel et confirmer son retrait | NOT RUN | N/R |
| A08 | Afficher un état fondé sur la SA réelle | NOT RUN | N/R |
| A09 | Afficher des compteurs cohérents avec le trafic | NOT RUN | N/R |
| A10 | Afficher un diagnostic exploitable | NOT RUN | N/R |
| A11 | Vérifier protection et non-divulgation de la PSK | PARTIAL | L'API 1.0.54 rapporte une PSK présente ; contrôle complet N/R |
| A12 | Gérer chaque tunnel sans modifier les autres | NOT RUN | N/R |
| A13 | Refuser une activation non autorisée | PARTIAL | 1.0.54 : 409 `tunnel_not_authorized` ; 1.0.57 : 503 indéterminé ; 1.0.58 sous HVCI : 409 `site_ipsec_policy_expired`, aucun processus site-à-site. Refus du hash non autorisé avec politique valide encore N/R. Preuve privée `windows-custom-expired-refusal-158.json` |
| A14 | Refuser les opérations sans session ou droits requis | PARTIAL | 1.0.57 LAB, 2 décembre 20:21 UTC : GET site-to-site et runtime sans session refusés 401 ; autres opérations et rôle insuffisant N/R. Preuve privée `windows-unauthenticated-read-1.0.57.json` |
| Q01 | Installer le candidat signé sur Windows vierge | NOT RUN | N/R ; 1.0.54 historique installé |
| Q02 | Mettre à niveau depuis 1.0.54 | PASS | 1.0.56 LAB build 02 : MSI signé, code 0, version 1.0.56 et deux services `Running` ; API relit brouillon, PSK présente, publication/checkpoint 2 et absence de reprise manuelle. Une lecture ultérieure observe le moteur en révision 1 : application de 2 non établie, traitée séparément en Q06 |
| Q03 | Désinstaller et vérifier les ressources du candidat | NOT RUN | N/R |
| Q04 | Restaurer après échec de mise à niveau | NOT RUN | N/R |
| Q05 | Redémarrer et vérifier l'état des tunnels | NOT RUN | N/R |
| Q06 | Restaurer la configuration et vérifier le moteur | PARTIAL | Après mise à niveau, checkpoint 2 et moteur observé en 1 ; publication de reprise 3 signée et revue sans placement. Fraîcheur indépendante du journal moteur non établie ; aucune restauration ni application prouvée |
| Q07 | Conserver le trafic à travers un renouvellement de SA | NOT RUN | N/R |
| Q08 | Reprendre après interruption du service ou du réseau | NOT RUN | N/R |
| Q09 | Refuser un paquet ou une configuration falsifiés | NOT RUN | N/R |
| Q10 | Vérifier signatures et révocation sans affaiblissement | PARTIAL | MSI 1.0.58 : signature valide et chaîne X509 invitée Online/ExcludeRoot/EKU signature de code PASS sous HVCI ; audit LAB des métadonnées exemptées PASS. Refus natif d'une signature révoquée N/R |
| Q11 | Exécuter le scénario VPN avec Secure Boot actif | PARTIAL | Secure Boot observé actif sur le banc ; VPN N/R |
| Q12 | Exécuter le scénario VPN avec HVCI actif | PARTIAL | 1.0.57 LAB, 2 décembre 20:33 UTC : VBS et HVCI observés actifs après redémarrage, Secure Boot actif ; SA et trafic VPN N/R. Preuve privée `windows-hvci-after-restart-1.0.57.json` |
| Q13 | Qualifier la coexistence avec SSL-VPN | NOT RUN | À coordonner avec SSL |
| Q14 | Vérifier signature, empreinte et provenance du MSI LAB | PASS | 1.0.60 LAB build 02 signé, source `0ea52e33`, SHA-256 `4A5C2574227EB9C70309C8DDD8908F28718FC513AB618AD7D54AFB710845F33F` ; 2 394 fichiers extraits vérifiés, condition LAB et audit interne PASS. Contrôle statique, candidat non installé |
| Q15 | Fournir procédure de recette et de mise en production | PARTIAL | Suivi et scripts de banc ; [brouillon de préparation](PROCEDURE_PREPARATION.md), séquences et retour arrière qualifiés N/R |
| Q16 | Vérifier licences et droits de redistribution | PARTIAL | Textes strongSwan/OpenSSL identifiés ; revue complète des obligations et composants requise |
