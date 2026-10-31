# Non-régression intégrée phase 10A — `LAB_ONLY`

Campagne du 1er novembre 2026 sur les sources intégrées, sans installation de pilote, création de VM, modification d'interface/route/DNS ou connexion à un réseau de production. La compilation **réelle** du pilote sous EWDK est archivée séparément dans [phase10a-wdk](../phase10a-wdk/README.md). Les bancs C ci-dessous utilisent des **stubs** NDIS : ils ne remplacent ni cette compilation ni des essais PnP Windows.

| Contrôle | Résultat | Preuve |
|---|---|---|
| Modèles C queue/OID/RX/cycle avec GCC, `-Wall -Wextra -Werror`, ASan/UBSan | **12 bancs réussis** après la correction `SourceHandle` ; copie temporaire LF du script sous WSL supprimée après exécution. | [journal final](c-models-after-sourcehandle.txt) ; [étapes antérieures](c-models.txt), [pool](c-models-after-pool.txt) |
| Contrat IPC C, GCC/ASan/UBSan | Tests de bornes, version, rattachement et messages malformés réussis ; aucun IOCTL noyau testé. | [journal final](c-ipc-final.txt) |
| Agent .NET Release et tests client/agent | Build et tests réussis, y compris encodeur IPC LAB_ONLY et refus d'ouverture sans pilote ; aucun essai SCM réel. | [build](agent-build.txt), [tests](client-tests-final.txt) |
| API HTTP .NET | Tests réussis, sans nouveau contrôle réseau Windows. | [journal](api-tests.txt) |
| Console Web | **9 tests réussis**, build Vite/TypeScript réussi. | [tests](web-tests.txt), [build](web-build.txt) |
| Rust workspace | **77 tests réussis, 0 échec, 2 bancs ignorés** sous WSL2 ; aucun code Rust modifié par 10A. | [journal](rust-tests.txt) |
| Cohérence projet/INX | Contrôle statique réussi pour **10 sources** ; fixture avec nom SYS incohérent refusée. Cela ne valide ni INF WDK, ni signature. | [positif](package-static-final.txt), [négatif](package-negative.txt) |

Les tests vérifient le code atteignable sans pilote installé. Ils ne prouvent pas l'initialisation PnP, l'IRQL réel, le drainage RX, l'ACL d'un objet noyau, l'accès LocalSystem↔utilisateur standard, un lien actif, ARP ou ping Windows. La [matrice de qualification](../phase10-prep/QUALIFICATION-PAQUET-RECETTE.md) détaille les gates restantes.
