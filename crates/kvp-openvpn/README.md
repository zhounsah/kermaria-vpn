# OpenVPN TUN/L3 — contrôle management expérimental

Ce module autonome implémente une passerelle management de refus par défaut.
Il ne lance pas OpenVPN et ne permet **aucune admission**. Il traite les
notifications `CLIENT`, refuse CONNECT et REAUTH et demande la fermeture
immédiate en cas de REAUTH. Une commande écrite n'est pas une confirmation de
son exécution. Les événements exposés ne contiennent aucun environnement ni
secret. Les entrées sont bornées ; toute erreur met fin au traitement.

Préconditions du futur raccordement : service OpenVPN externe maintenu en mode
serveur TUN, validation des certificats et CRL, `management-client-auth`, canal
management local authentifié et exclusif, arrêt du service en cas de perte du
contrôleur, et ACL réseau par défaut deny indépendantes. Le module ne vérifie
pas ces préconditions et n'ouvre ni socket ni port. L'appelant fournit un flux
déjà sécurisé et doit arrêter le backend si la boucle échoue ou se termine.

L'admission positive exige encore une identité de certificat attestée par le
backend, une politique signée courante et anti-rejeu, le binding explicite
organisation/session/route, la révocation continue, l'application des ACL et
la preuve de fermeture. Un résultat management ne constitue pas une preuve de
trafic. Aucun code OpenVPN n'est incorporé ; aucune interopérabilité réelle ni
qualification Windows n'est revendiquée.

Protocole : https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt
