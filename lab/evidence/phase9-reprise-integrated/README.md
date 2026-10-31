# Validation intégrée — reprise phases 9/10 `LAB_ONLY`

Campagne du 31 octobre 2026 après intégration des chantiers agent, WPF et Web. Le dépôt a été testé depuis RDC-07 et WSL2 ; **aucun pilote ni service SCM n'a été installé**, aucune interface, route ou DNS de RDC-07 n'a été changée. La VM WDK et ses DVD sont documentés séparément dans [la preuve OOBE](../phase9-wdk-build/README.md).

| Contrôle | Résultat | Preuve |
|---|---|---|
| Rust workspace, `cargo test --workspace --offline --locked` | 77 tests réussis, 0 échec, 2 bancs ignorés | [journal](rust-tests.txt) |
| Rust format et Clippy strict | Réussis | [format](rust-fmt.txt), [Clippy](rust-clippy.txt) |
| Modèles C pilote, GCC/ASan/UBSan avec faux NDIS | 12 bancs réussis ; script copié temporairement en LF pour WSL puis copie supprimée | [journal](c-models.txt) |
| Agent, WPF et API .NET Release ; console Web | Compilations réussies | [agent](agent-build.txt), [WPF](wpf-build.txt), [API](api-build.txt), [Web](web-build.txt) |
| Tests agent/client, API HTTP et Web | Réussis ; 8 tests Web | [client](client-tests.txt), [API](api-tests.txt), [Web](web-tests.txt) |
| Agent LAB_ONLY en processus | Deux cycles IPC et collision de pipe réussis ; **pas d'essai SCM** | [journal](client-process-lab.txt) |
| Console Web dans Chrome à 1440×900 | API réelle LAB_ONLY avec moteur HTTP **synthétique** ; commandes désactivées pour auditeur et actives pour administrateur ; aucun clic de mutation | [captures et limites](web-browser/README.md) |
| L2 Linux, trois namespaces WSL | ARP OS, QUIC, ping 2/2 dans chaque sens, refus inter-organisation, nettoyage | [résumé](l2-netns/summary.json), [journal](l2-netns-run.txt), PCAP dans `l2-netns/` |
| L3 IPv4 Linux, trois namespaces WSL | ARP des passerelles, QUIC, TTL 63, ping 2/2 dans chaque sens, refus inter-organisation, nettoyage | [résumé](l3-netns/summary.json), [journal](l3-netns-run.txt), PCAP dans `l3-netns/` |

Les binaires Linux ont été reconstruits [ici](linux-binaries-build.txt) avant les deux campagnes. Les certificats et politiques éphémères étaient sous `/tmp` et ont été supprimés avec les dossiers de travail après copie des journaux et PCAP, sans clés privées dans le dépôt. Les noms de namespaces ont été vérifiés absents après les essais. Les campagnes L2/L3 utilisent **un seul noyau WSL** ; elles préservent la régression du moteur mais ne démontrent aucune carte ou aucun ping Windows.

La compilation WDK, InfVerif et les essais de pilote restent non exécutés tant que l'OOBE et l'accès invité ne sont pas achevés. Les tests de service en processus ne qualifient pas le Service Control Manager ni l'IPC LocalSystem↔utilisateur standard.
