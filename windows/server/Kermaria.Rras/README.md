# Inventaire RRAS consultatif

L'énumération locale utilise `MprAdminConnectionEnum` niveau 0 et ne modifie pas RRAS. Le résultat est borné, les champs fixes UTF-16 sont contrôlés et une réponse partielle ou mal formée est refusée. Le nom et le domaine sont ceux rapportés par RRAS, sans preuve indépendante de l'identité ni liaison au certificat. Les indicateurs sont conservés à titre diagnostique ; aucun ne produit une préadmission. Le protocole reste `Unknown` et le provisionnement `Unavailable`.

## Étude des API Windows

- [MprAdminConnectionEnum](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/nf-mprapi-mpradminconnectionenum) documente les niveaux 0 à 3, pas un niveau 4. [RAS_CONNECTION_0](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ras_connection_0) rapporte notamment utilisateur/domaine, mais le même bit est documenté pour ARAP et IKEv2 ; PPP ne distingue pas SSTP.
- [RAS_CONNECTION_4](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ras_connection_4) décrit un type de périphérique SSTP/IKEv2, mais la voie d'énumération documentée ci-dessus ne promet pas cette structure. Sa présence dans les en-têtes ne justifie pas l'appel d'un niveau non documenté. [MprAdminConnectionEnumEx](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/nf-mprapi-mpradminconnectionenumex) documente une sortie `RAS_CONNECTION_EX` sans ce champ. Les noms de ports/périphériques ne sont pas utilisés comme preuve du protocole.
- Les structures d'énumération examinées ne fournissent pas de liaison vérifiable entre certificat client et principal par session. L'authentification, la chaîne et la révocation ne peuvent pas être déduites d'un nom ou d'un état de service. Une source native authentifiée, sa corrélation au cycle de vie d'une session, la PKI, la politique et les ACL restent à concevoir et qualifier.

Les tests du projet `Kermaria.Rras.Tests` utilisent des doubles et des structures fabriquées x86/x64. Ils ne valident ni ABI sur serveur RRAS actif, ni protocole, ni certificat, ni trafic. Pas de `Connected` ni d'autorisation déduite ; une recette native nécessite une VM DEV isolée autorisée.
