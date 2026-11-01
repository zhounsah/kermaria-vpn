# Phase 10 - preflight des secrets de laboratoire et ACL VM (2026-11-01)

## Etat confirme
- Dans KVP-P10-SERVER (Windows Server 2025, VM UUID c31f4734-7a60-4851-8925-a4c70175a0e1), `C:\LAB_ONLY\KermariaVPN-Phase10\config` est vide (0 fichier) et a une DACL protegee (`AreAccessRulesProtected=True`).
- Lecture ACL de l invite : AUTORITE NT\Systeme FullControl et BUILTIN\Administrateurs FullControl, sans autre ACE affichee. L utilisateur a egalement confirme cet etat depuis la console Windows.
- Dans l invite, le binaire `kvp-server-lab-1ef6260.exe` reste present et son SHA256 avait ete confirme identique a l artefact source F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC.
- Sur RDC-07, les 13 fichiers generes restent uniquement sous `%TEMP%\kvp-p10-guest-fixtures-20261101`, avec ACL racine protegee. AUCUNE CLE PRIVEE N EST ARCHIVEE DANS GIT.
- Verification `cryptography` Python 50.0.2 : signature Ed25519 de `policy.json` valide, bindings des deux certificats clients conformes, regles port1/port2 bidirectionnelles, chaine de signature CA valide pour serveur, client A et client B.
- Le certificat serveur est coherent avec sa cle privee et son SAN contient les IP 198.18.10.1 et 198.18.20.1. Les deux journaux sont vides ; cle HMAC du journal de politique de 32 octets.
- Politique temporaire lab-org revision 1 : environ 3553 secondes de validite restantes au controle de 22:46 CET. Si expiree avant le demarrage, regenerer une NOUVELLE campagne avec nouveau dossier vide et proteg├® ; ne pas reutiliser une signature perimee.

## Refus d execution et limites
- Une tentative de transfert programme du certificat public `ca.der` par PowerShell Direct vers la VM a ete refusee par les controles de securite de l outil. Aucune autre methode de transfert n a ete tentee pour contourner le refus.
- Une verification read-only ulterieure dans la VM confirme toujours le dossier `config` vide (0 fichier) et ACL protegee.
- Une tentative de smoke test local du serveur avec ce jeu de fichiers n a produit aucune sortie interpretable via l outil ; lecture ulterieure des processus/sockets n a identifie aucun serveur persistant. NE PAS declarer le smoke test reussi.
- Les tests de QUIC loopback reussis au commit 18c9438 utilisaient leur propre jeu de fixtures ; ils ne remplacent pas le smoke test de ces 13 nouveaux fichiers.
- AUCUN certificat ou fichier de secret de cette campagne n a ete installe dans KVP-P10-SERVER ; aucun service ni listener QUIC n a ete demarre avec eux.
- Les regles firewall ICMP controle des deux segments Private restent distinctes. La configuration actuelle n etablit pas de tunnel NDIS.
- La compilation DATA_TRIAL et la qualification NDIS Pause/Halt demeurent non realisees.

## Passage de relais
- Ne pas modifier `config` ou demarrer le service avec une campagne dont les certificats, la politique et les journaux n ont pas ete installes par un processus autorise.
- Autoriser et auditer explicitement le transfert des seuls fichiers necessaires au serveur ; conserver les cles client uniquement pour les machines client concernees.
- Dans la VM, confirmer chaque hash source/destination, les ACL effectives des fichiers et l absence de route par defaut et de forwarding avant un lancement cible.
- Ne pas confondre avancee sur le serveur Rust et test du miniport DATA_TRIAL : la phase 10 reste en cours.
