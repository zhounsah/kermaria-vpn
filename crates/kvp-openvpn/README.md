# OpenVPN TUN/L3 — contrôle management expérimental

Ce module autonome implémente une passerelle management de refus par défaut.
Il ne permet **aucune admission**. Il traite les
notifications `CLIENT`, refuse CONNECT et REAUTH et demande la fermeture
immédiate en cas de REAUTH. Une commande écrite n'est pas une confirmation de
son exécution. Les événements exposés ne contiennent aucun environnement ni
secret. Les entrées sont bornées ; toute erreur met fin au traitement.

Le superviseur `supervisor::supervise`, compilé uniquement sous Linux, lance un
processus externe sur configuration **LAB_ONLY de confiance**, crée un sous-répertoire
privé et une socket Unix, puis vérifie via `SO_PEERCRED` le PID et l'UID de
l'enfant. Il impose `management-client`, `management-client-auth` et
`management-hold` : il ne libère jamais l'attente. Perte du flux, erreur, sortie
prématurée ou délai entraînent l'arrêt et la récolte de l'enfant. Le processus
est aussi arrêté par un garde de portée en cas d'erreur ou de panique normale ;
`management-client` demande à OpenVPN de quitter à la perte du canal.

Le parent de socket doit être un répertoire existant appartenant à l'utilisateur
effectif, sans permissions groupe/autres. Le binaire et le fichier de configuration
doivent être approuvés et contrôlés par l'appelant : ils ne sont ni authentifiés,
ni analysés ; pas de daemonisation, scripts, plugins, sous-processus, changement
de canal ou de compte. Le contrôle du PID/UID et des permissions n'isole pas un
administrateur ni un processus hostile de même UID ayant accès au répertoire ;
les chemins parents doivent eux aussi être fiables. Un délai d'inactivité ferme
le superviseur même si le serveur est sain. Un changement d'UID du backend est
refusé. L'arrêt vérifié concerne le processus enfant uniquement, sans supervision
d'un service externe ni de descendants. Pas de disponibilité Windows ici.

La configuration, le mode TUN, la PKI/CRL, les ACL, la version du binaire et
le respect effectif des options ne sont pas vérifiés. Le superviseur ne lance
pas de socket réseau lui-même ; aucun service réel n'a été démarré dans les tests.
La primitive `run` peut toujours recevoir un flux de l'appelant ; dans ce cas
celui-ci reste responsable de l'authentification et de l'arrêt du backend.

L'admission positive exige encore une identité de certificat attestée par le
backend, une politique signée courante et anti-rejeu, le binding explicite
organisation/session/route, la révocation continue, l'application des ACL et
la preuve de fermeture. Un résultat management ne constitue pas une preuve de
trafic. Aucun code OpenVPN n'est incorporé ; aucune interopérabilité réelle ni
qualification Windows n'est revendiquée.

Les tests de supervision utilisent un binaire fictif activé par la feature
`test-backend` : `cargo test --manifest-path crates/kvp-openvpn/Cargo.toml
--features test-backend --offline`. Ne jamais utiliser ce binaire comme serveur.

Protocole : https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt
