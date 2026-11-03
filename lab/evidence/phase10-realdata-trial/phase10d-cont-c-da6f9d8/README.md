# Phase 10D — continuation du lot C

Relevé du 3 novembre 2026, 20:39 UTC. Branche `codex/p10d-cont-c-da6f9d8`, base propre `da6f9d8e73a728e9de99aaf43052baf8addd6e0b`. Source testée : `eacafee2eeb577b20871a545e2f7a13e1c88309d`. Aucun accès VM, transfert ou installation.

## Audit du chemin et limites

- `QuicTransportLab` configure TLS 1.3, ALPN KVP3 pour la session active, identité client, racine dédiée et validation plateforme du certificat serveur, du nom et de la révocation. Le serveur utilise mTLS et une politique Ed25519 vérifiée. La configuration n'établit pas une révocation TLS en cours de session : côté serveur la CRL client est optionnelle et chargée au lancement ; côté client le contrôle de chaîne est lié à la connexion.
- `VerifiedPolicy::authorize` lie certificat, organisation et hub, vérifie l'intervalle de validité et les sujets révoqués ; `build_fabric` configure port access, VLAN, MAC source autorisée et règles entre ports. Le serveur délivre dans KVP3 les paramètres du binding signé. Les tests de processus et loopback incluent refus inter-organisation, faux nom ou CA, usurpation et rechargement de politique ; ces essais ne sont pas une qualification exhaustive de sécurité.
- Le service compare l'identité locale et l'admission, récupère KVB2, établit le bail, réserve les deux directions et contrôle leurs présences KPH1 avant KVL1. Il ne libère les pompes qu'après contrôle de KVL0. Ces constats proviennent de la source et de tests à doublures, pas d'un pilote chargé.
- Le serveur vide les sessions après politique actualisée ou expirée, par surveillance périodique. Le test `expiration_closes_a_live_session` observe la fermeture, pas une limite stricte : entre échéance et prochain contrôle, des trames peuvent encore être traitées ; des opérations déjà engagées peuvent terminer. Aucune garantie de révocation TLS instantanée n'est avancée. Les horloges doivent être synchronisées et leur dérive mesurée.

## Corrélation ajoutée

La lacune constatée était l'absence de trace serveur permettant de rapprocher les trames des traces locales de service. `eacafee` ajoute `KVPN_LAB_FRAME_TRACE=LAB_ONLY` : sans cette valeur exacte, la trace est désactivée. Les événements JSON, bornés aux 256 premiers par processus, décrivent `quic_read_local` et `delivery_queued_local` avec SHA-256, longueur, organisation, hub, port, session et heure Unix en millisecondes. L'entrée est observée après lecture QUIC et vérification de session ; la sortie confirme uniquement une mise en file locale. Une file saturée ne produit pas de faux succès. Aucun contenu de trame n'est journalisé ; son empreinte peut cependant identifier des trames répétées et doit être traitée comme donnée de diagnostic sensible.

En KVP3, l'identifiant de session aléatoire est aussi transmis au client. Pour corréler, associer la trace TX du service émetteur à `quic_read_local`, puis `delivery_queued_local` à la trace RX du service destinataire avec session, ports, hash, longueur et horodatage. Des trames identiques peuvent partager le même hash : il faut tenir compte de la répétition, du temps et des autres étapes, sans affirmer un appariement unique. Un routeur peut modifier une trame et son empreinte. Une fois la limite atteinte, les observations manquantes ne signifient pas une perte réseau. La mise en file ne prouve ni écriture QUIC complète, ni réception distante, ni RX_PUSH, ni indication NDIS ou réception Windows.

## Tests et preuves

- `cargo test --offline --locked -p kvp-server -p kvp-transport-quic` sous WSL, code **0**, **50 réussis, 2 ignorés** ; [journal](cargo-test.log). Le cache Cargo existant a été utilisé. Les tests impliquent des connexions QUIC loopback réelles et trames synthétiques ou des modèles, jamais NDIS.
- `KVPN_LAB_FRAME_TRACE=LAB_ONLY cargo test --offline --locked -p kvp-server --test dual_endpoint_security both_listeners_share_acl_claims_and_close_on_shutdown -- --nocapture` : code **0**, [journal](trace-loopback.log). Les deux paires lecture/file présentent chacune la même empreinte, les bons ports opposés et des sessions distinctes. Les deux clients synthétiques reçoivent bien leurs trames dans ce seul test loopback.
- Même test sans la variable, code **0**, [journal](trace-default.log) ; vérification Python des JSON : quatre événements attendus dans le cas opt-in et aucun événement `frame_trace` dans le cas par défaut, code **0**.
- Le test unitaire `frame_trace_identifies_local_stage_without_payload` contrôle le SHA-256 d'un vecteur connu, l'identifiant, la longueur et l'absence du contenu brut. `cargo fmt -p kvp-server -- --check` et `git diff --check` : codes **0**.
- Une première commande enveloppant le test de trace avec `bash -lc` a retourné **1** à cause de l'expansion PowerShell des variables de sortie du wrapper ; le journal affichait pourtant le test réussi. La commande directe `wsl.exe env` ci-dessus a été relancée avec code **0**, en conservant un journal de cette relance.

## Statut

Le déploiement du service corrigé reste bloqué par le refus de transfert précédemment identifié : aucun autre canal n'a été tenté. Aucun TX émis par Windows, RX indiqué à NDIS, Connected réel ou trajet NDIS ↔ service ↔ QUIC n'est démontré par ce lot. La phase 10D reste ouverte et 10E n'est pas engagée.
