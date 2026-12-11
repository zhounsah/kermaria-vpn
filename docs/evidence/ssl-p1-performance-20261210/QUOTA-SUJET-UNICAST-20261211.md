# SSL P0 · quota unicast client vers le LAN

## Constat

Sur la base `530140f7`, le port créé depuis un `SubjectBinding` reste à **1 000 trames par fenêtre d’une seconde**. Le nouveau témoin Windows utilise un échange TLS/TCP réel sur loopback et une admission KVP4 sans certificat client, une fois avec un compte Password local et une fois avec un compte AD du broker de fixture. Une fois la session admise, le dispatch injecte les trames avec l’identité et la génération observées, à horloge contrôlée. Dans les deux cas la file de sortie du pont reçoit 1 000 unicasts complets et la trame suivante est refusée par le quota. Chaque remise est drainée immédiatement pour éviter de confondre quota et saturation de file.

Le témoin de dispatch s’arrête à la file du pont. Il n’ouvre aucune capture Npcap et ne mesure aucun débit Windows natif. Le test AD utilise le broker de fixture. Le plafond de l’entrée physique est un autre compteur, dans l’autre sens. [Quota de l’entrée du pont](QUOTA-PONT-UNICAST-20261211.md)

## Réglage

Le rattachement explicite d’un compte local ou d’un utilisateur AD **L2 uniquement** peut configurer `maxUnicastFramesPerSecond` dans le parcours habituel de la console. L’API compile ce choix dans `subject_bindings[].max_unicast_frames_per_second` signé. La borne est de 1 à 65 536, comme pour le quota du pont. Une valeur vide revient à la politique ordinaire. Le réglage n’est pas propagé par un modèle de groupe et disparaît si le sujet quitte le périmètre L2 seul.

Le budget séparé s’applique uniquement à un unicast connu et autorisé vers un port **pont physique**. Les destinations inconnues, la diffusion, le multicast et les autres clients gardent le quota ordinaire. Le VLAN, l’ACL, la source MAC et l’admission courante gardent leurs contrôles. La révision chargée est comparée au quota demandé dans le contrôle d’application du rattachement. Une modification du quota seule conserve les règles et les coordonnées de l’accès. Le client et la négociation KVP4 sont inchangés.

Un moteur antérieur rejette la propriété signée inconnue. Le retour publie d’abord une révision compatible sans ce réglage par le parcours habilité. Le candidat signé 1.0.69 reste la référence du lot précédent.

## Vérification

- Fixture Rust `password_and_ad_subject_ingress_quota_to_bridge` sur Windows GNU. Les cas sans réglage et avec réglage 1 200 passent pour Password et AD. La trame après chaque plafond est refusée. Le trafic ordinaire de groupe et inconnu reste à 1 000 avec le réglage activé.
- Le switch garde le budget ordinaire pour un autre client. L’ACL retirée bloque la voie accélérée. La vérification de politique refuse valeur nulle dans le document signé, zéro, dépassement, droits L3 et altération après signature.
- Les trois bibliothèques Rust passent 120 tests. `ssl_tls_fabric` passe 11 tests, avec l’endurance opt-in ignorée. Le contrôle Release du binaire moteur passe.
- `Kermaria.Commercial.Tests/Tests.csproj --managed-policy-compilation` valide la compilation, la lecture de l’état appliqué, le retrait du quota et la préservation des ACL. Le build Release de `Kermaria.ControlApi` passe.
- Les huit tests Web de rattachement, TypeScript et Vite Release passent.

Rejeu d’intégration de `805661ca` sur `main` le 11 décembre. Le test Rust rétablit l’observation des deux plafonds exacts pour Password et AD. La signature et les bornes L2, la séparation vers un autre client, la compilation des rattachements et les huit tests Web passent sur le code intégré.

La recette native reprend le protocole coordonné précédent, avec une seule variable en sens client → LAN et le nouveau quota vérifié par la révision moteur. Comparer plusieurs fenêtres TCP et UDP soutenues et garder RSC/LSO constants. Aucune intervention sur SRV-25 et aucune version ni livraison supplémentaire dans ce lot.
