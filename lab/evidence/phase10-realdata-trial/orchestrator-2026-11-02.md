# Phase 10 — intervention orchestrateur du 2 novembre 2026

## Périmètre et provenance

- Orchestrateur : branche `lab/p10-realdata-trial-01`, HEAD initial `2a167a291b8d4a7c96e97432d05c87cd14c2963b`. `main` initial `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa` comportait trois éléments RX non suivis, conservés.
- Deux worktrees détachés distincts au même commit : agent A `p10-orchestrator-agent-a/source`, agent B `p10-orchestrator-agent-b/source`. Pas de fusion dans main.
- `git log -1 -- ...` identifie `24a9b7edc05a940e98ee391de49fc18e88385564` comme dernière révision des sources WDK ciblées ; `git diff` sur ces sources entre ce commit et HEAD est vide. Le README pilote a changé, pas les sources correspondantes.

## Agent A — WDK DATA_TRIAL

La console autorisée de `KVP-WDK-BUILD-LAB` exigée par `docs/PHASE10-DATA-TRIAL-BUILD-OPERATEUR.md` n'était pas disponible dans l'inventaire des fenêtres. Aucun prévol invité ni build n'a été lancé par une autre voie. Aucun SYS/PDB DATA_TRIAL nouveau, ni code de build, signature ou installation à rapporter. Le hash `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B` de l'archive en VM est issu de preuves antérieures et n'a pas été recalculé dans cette intervention.

Commandes locales de l'orchestrateur : `pwsh -NoProfile -File scripts/Test-DataTrialBuildEvidence.ps1` : sortie 2, `PASS_COMPLETE_LOCAL_EVIDENCE`, `MISSING_FOR_CURRENT_SOURCES`, zéro manifeste DATA_TRIAL correspondant, `TrialInstallAuthorized=false` ; `pwsh -NoProfile -File scripts/Test-DataTrialBuildEvidence.SelfTest.ps1` : sortie 0, PASS. Le gate contrôle les 28 pièces locales standard/candidat. SHA-256 de leur `summary.json` : `36493C2258D1268C4F5D663413123B449D9F31E83D187D03252BE417E2545717`.

Agent A a également exécuté ces deux scripts locaux read-only avec `powershell -NoProfile -ExecutionPolicy Bypass -File` : respectivement 2 et 0 ; ce paramètre est signalé explicitement. Il n'a pas exécuté de commande dans la VM WDK ni retenté un refus de contrôle d'exécution.

## Agent B — serveur QUIC

Rapport détaillé : `orchestrator-b/rapport-2026-11-02.md`, SHA-256 `D5B408AB635928F14D200188D561BFA4E3F9158E04A45D05D0F3F7416C93A748`. `git diff --quiet 91b9dbb HEAD -- crates Cargo.toml Cargo.lock` : 0. Hash local du binaire serveur `91b9dbb` : `1912DFC0DCD14D5223758F22FA26692953BB6FB63EB9CFA1DC9E8AA240E9764A` ; ancien `1ef6260` : `F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC`. Les cinq journaux locaux correspondent à leur manifeste ; les sessions documentées sont en boucle locale.

Une lecture seule ciblant la VM serveur via PowerShell Direct a retourné 1 sans sortie exploitable ; cause inconnue. Les trois VM, leurs ACL et leur topologie ne sont pas revalidées actuellement. Le refus antérieur de transfert de `ca.der` n'a pas été retenté ni contourné. Aucun nouveau transfert, lancement de serveur ou session inter-VM n'est établi.

## Portée et prochaine action

Phase 10 EN COURS : aucune compilation DATA_TRIAL actuelle, aucun trafic NDIS Windows A/B, ARP ou ICMP VPN n'est démontré dans cette intervention. Les antécédents PnP/IPC et QUIC loopback gardent leur portée propre. Les risques d'admission QUIC, de durée de vie des références et de Pause/Halt/RX sont ouverts. Aucune modification HOME.BZH ou installation de pilote effectuée dans cette intervention ; aucune vérification exhaustive actuelle des systèmes de production n'est revendiquée.

Prochaine action prioritaire unique : faire exécuter le prévol puis les deux builds DATA_TRIAL dans la console explicitement autorisée de la VM WDK selon le guide opérateur, puis recueillir et vérifier leurs preuves. Le refus de transfert des certificats doit par ailleurs être levé ou clarifié par l'autorité compétente avant toute reprise de cette opération.
