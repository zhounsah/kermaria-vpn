# Qualification visuelle WPF RC2 — clone isolée

## Périmètre et identité

Le 7 novembre 2026, l'essai a porté uniquement sur `KVP-RC2-MSI-QUAL-CLONE-20261107`, UUID Hyper-V `a7dc1752-04e2-4854-9e35-e293e7ba4345`, sur l'hôte explicite `KERMARIA-SRV-01.home.bzh`. Avant la tâche temporaire et à la vérification finale, la VM était en fonctionnement et ses deux cartes Hyper-V n'étaient reliées à aucun commutateur. Le produit MSI enregistré était `Kermaria VPN LAB_ONLY` `0.1.2`, ProductCode `{24B7EB26-EA34-4D25-9FD9-59E8176BE172}`.

L'exécutable WPF installé avait le SHA-256 `e6a0c321710f194c99eba83109e65d12630b595b902dd94c5421d5d6448c1e32`, identique à l'entrée WPF du manifeste de livraison signé associé au commit `d20149975bfafd24864667696ab26d1f87494f2c`. La session console `1` était active sous l'administrateur local. Aucun pilote, réseau, profil ou configuration VPN n'a été modifié ; aucune installation MSI n'a été relancée.

## Résultat observé

Le raccourci du MSI a été ouvert depuis le menu Démarrer dans la session console existante. La fenêtre WPF réelle s'est affichée et est restée visible après plus de huit secondes. Une vérification ultérieure à 04:33:43, heure de Paris, a observé le processus installé PID `7684`, démarré à 04:30:17 dans la session `1`, répondant et toujours présent. L'agent et l'updater étaient arrêtés ; l'interface affichait « Service indisponible » et les champs de session, profil et statistiques « Non disponible ». Aucun clic sur `Connecter` ou `Déconnecter` n'a été effectué.

La [capture limitée au contenu WPF](evidence/WPF_RC2_ETAT_INDISPONIBLE_20261107.png) est issue de la console native après maximisation. Elle a été recadrée pour exclure le bandeau utilisateur, le bureau et la barre des tâches ; son SHA-256 est `c116f5f26ee6cc430e93eaaa396c4aea076e11584a8ba8d7f1e448b17d57be23`. Elle ne provient ni du mode mock ni d'une reconstruction synthétique. Elle atteste l'affichage observé, sans prouver une connexion, une session ou du trafic VPN.

Lors de la navigation dans le menu Démarrer, une fenêtre de configuration OneDrive s'est ouverte involontairement sur la clone. Aucun identifiant ni mot de passe n'y a été saisi ; elle est restée en arrière-plan. La fenêtre Sysprep préexistante a été observée sans action sur ses commandes.

## Diagnostic du lancement précédent

Une tâche temporaire interactive distincte a été créée après contrôle de l'UUID, des NIC et du produit. Sur la période de surveillance de dix secondes, son état était `Queued`, son dernier résultat `0`, et aucun processus WPF n'a été observé. La tâche a été retirée. Le journal opérationnel du Planificateur était désactivé. Ce résultat montre qu'un code de tâche `0` n'établit pas à lui seul que son action a démarré ; il ne démontre pas la cause exacte de la disparition signalée lors de l'essai précédent. Aucun événement Application `1000` ou `1026` relatif au client n'a été relevé dans la fenêtre de contrôle.

## Correction locale de taille

Sur cette console de 1024 pixels de large, la fenêtre initiale MSI `1180 × 820` dépassait la surface disponible et sa partie droite était coupée. La maximisation a rendu les éléments visibles et a permis la capture ci-dessus. Le code client de cette branche ajuste désormais les dimensions et minima initiaux à la zone de travail principale et centre la fenêtre dans cette zone. Les calculs de taille normale, petite, très petite et invalide sont testés localement avec `--initial-window-bounds`.

Cette correction a été compilée et testée dans le worktree ; elle n'a pas été intégrée au MSI installé ni validée visuellement dans la clone. La preuve visuelle concerne donc le MSI `d201499` tel qu'installé, après maximisation manuelle, et non la nouvelle taille initiale.
