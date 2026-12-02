# Recette fonctionnelle — scénarios à exécuter

Ce document définit des critères de validation, pas des résultats acquis. Codex doit adapter les commandes/tests au code et à l'environnement constatés. Relever la version, l'environnement, les preuves et le verdict PASS / FAIL / BLOCKED / NOT RUN. Les scénarios impliquant production sont à exécuter en qualification avant autorisation de déploiement.

| ID | Scénario | Résultat attendu |
|---|---|---|
| AUTH-01 | Installation, création d'un hub, création d'un utilisateur Password depuis le Web, connexion d'un client neuf | Connexion autorisée selon ACL avec identifiant/mot de passe et certificat serveur validé ; aucun certificat client ni action dans politiques signées. |
| AUTH-02 | Mauvais mot de passe, tentatives répétées, certificat serveur invalide | Échec ; protections contre tentatives ; aucune fuite de secret. |
| AUTH-03 | Changer le mot de passe, désactiver le compte | Ancien mot de passe refusé ; nouvelles connexions bloquées après désactivation ; comportement des sessions actives conforme à la politique. |
| AUTH-04 | AD parent/enfant, groupes autorisés et non autorisés | Identités correctes, accès autorisé seulement aux membres prévus ; panne AD traitée sans accès indu. |
| AUTH-05 | RADIUS et modes certificat | Authentification réelle par mode ; refus des certificats expirés, non approuvés, révoqués selon politique ; preuve de possession. |
| NET-01 | L2 Ethernet sur pilote officiel | ARP, trafic IPv4/IPv6, broadcast et multicast ; fonctionnement bidirectionnel et isolation. |
| NET-02 | VLAN access et trunk, dont VLAN 61 en qualification | Captures des deux côtés confirmant les tags attendus ; VLAN non autorisé refusé ; pas de fuite inter-hubs. |
| NET-03 | L3 Wintun | Échanges IP, routes et ACL conformes ; trafic refusé hors périmètre. |
| NET-04 | Pont, charge, MTU, reconnexion | Pas de boucle, comportement MTU mesuré, débit/latence/pertes documentés, stabilité ; aucun changement de production implicite. |
| NATIVE-01 | Sur un hôte dédié et avec un réseau approuvé, activer puis désactiver IKEv2, L2TP/IPsec et WireGuard depuis le Web. Utiliser des écoutes de contrôle configurées et distinctes. | La passerelle confirme la sélection. Chaque protocole est vérifié par admission réelle et trafic bidirectionnel selon les droits. Refuser le protocole désactivé, la préautorisation Kerberos invalide et le certificat machine incorrect. Vérifier la fermeture du bail, le refus en l’absence de configuration et la coexistence avec le SSL-VPN. |
| NATIVE-01 · Remplacement de RRAS | Exercer les deux accès IPsec avec les clients Windows prévus, dont deux clients L2TP simultanés derrière le même NAT. Retirer un droit actif et envoyer du L2TP sans IPsec. Vérifier le chemin WireGuard avec RRAS arrêté sur le banc. | Les états natifs IKE/ESP et, pour L2TP, PPP correspondent aux sessions autorisées. Le trafic circule selon les ACL et s’arrête après révocation. Le L2TP sans protection est rejeté. La configuration et les écoutes du SSL-VPN et du site-à-site restent opérationnelles. |
| CONF-01 | Modifier utilisateur, groupe, VLAN ou ACL | Application effective au moteur depuis le Web ; affichage d'état vérifié ; aucune action cryptographique manuelle ordinaire. |
| CONF-02 | Échec d'application, redémarrage, expiration/renouvellement | État d'erreur explicite, conservation sûre des droits, pas de rétablissement des droits révoqués ; renouvellement automatique normal si politiques signées conservées. |
| SEC-01 | Politique falsifiée, rejeu/rollback, checkpoint divergent | Refus ou procédure de récupération sécurisée selon le modèle de confiance ; aucune validation fictive. |
| OPS-01 | Installer/mettre à jour/désinstaller sur Windows 11 et Server 2025 | Pilotes signés, Secure Boot/HVCI maintenus quand activés ; migration et restauration sûres. |
| OPS-02 | Coexistence SSTP/SoftEther, écouteurs et HA | Services existants préservés ; bascule vérifiée, délai et effet sur sessions mesurés, pas de collision de ports. |
| UX-01 | Opérations courantes de bout en bout | Administrateur n'ouvre jamais la page Politiques signées ; champs contextuels ; erreurs compréhensibles ; FR/EN cohérents. |
| UX-02 | MSI client neuf en session Windows standard, mode simple par défaut, puis passage en mode avancé selon les droits | Le choix du profil et ON/OFF pilotent le service réel. L’état et la durée restent cohérents après fermeture de la fenêtre et réouverture depuis la zone de notification. Vérifier notifications, langues, thèmes, DPI et erreurs pour chaque scénario. |
| MAN-01 | Appliquer une politique machine sur un client Windows installé et utiliser les commandes avec un jeton standard puis administrateur | Le service applique profil imposé, refus de modification et de déconnexion même si l’interface est fermée. Vérifier le refus d’une politique illisible, la reprise après remplacement, la distribution GPO/MDM, la désinstallation et Always On avant ouverture de session avec un profil machine autorisé. |

Aucun GO production en cas de régression critique, contournement d'authentification, fuite de VLAN, absence de preuve de compatibilité ou impossibilité de rollback sûr. Les seuils de performance doivent être convenus après mesure de référence, pas inventés.
