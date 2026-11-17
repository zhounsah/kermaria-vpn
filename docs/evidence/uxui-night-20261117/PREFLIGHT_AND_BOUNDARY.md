# Native preflight and operation boundary â€” 17 November 2026

Target explicitly authorized by user: KERMARIA-SRV-25.home.bzh. SoftEther SRV24 excluded. Latest user asks tests on SRV25 directly; no DEV VM changes were performed.

Observed before any upgrade:
- Windows Server 2025 Standard.
- Installed Kermaria VPN Server MSI 1.0.9.
- KermariaVpnServerManagement Running, Manual, application at Program Files/Kermaria VPN/Server/api, data at ProgramData/KermariaVPN/Server; loopback HTTP127.0.0.1:9443.
- No KermariaVpnServerEngine service observed.
- No Kermaria/Wintun/TAP/WireGuard signedPnP driver observed by the bounded inventory query.
- TCP443 HTTP.sys listener PID4, registered HTTPS+:443/SRA_{...} owned SstpSvc. Exclusive bind probes on127.0.0.1 and serverIPv4 both AccessDenied. No unrelated service stopped.

Backup actually performed before update:
- Remote-only private backup: ProgramData/KermariaVPN/Backups/uxui-night-20261117-preupgrade.
- Data7files, installation1505files; only managementservice briefly stopped then restarted.
- Config history SHA25612FB4F37E393FD976CBAE8F0B629958274F5D77481E9BA63F098ACECDD9CD372, source and copiedbackup identical.
- Passwords/tokens/privatekeys never returned to chat or evidence; their private files remain on the server in the restricted backup.
- SourceMSI1.0.9 and candidate1.0.10 copied by SMB to remote ProgramData/KermariaVPN/Staging/uxui-night-20261117. Hashes match knownsignedreleases. Copying is not installation.

Actual control interruption:
- First RDP realconsole screenshot archived at screenshots/20261117005924-srv25-1.0.9-parametres-avant.png. It was JPEG at screenshotAPI output; PNGfile was losslessly transcoded without contentchanges, raw.source.jpg preserved. It shows real1.0.9page in its thenloadedstate, not proof of currentauthenticatedAPIaccess or VPN.
- Subsequent CUA transport closed during a login-screen observation. No successfulnewlogin claimed. Native UI automation currently interrupted.
- An exec command preparing/transferring a signed maintenance upgrade script was rejected by automatic approval review: blocked by policy. That whole command did not execute. No MSI launched, no maintenancehelper created/copied, no upgrade performed. The same operation has not been retried using another channel or equivalent formulation.

Rollback readiness, not executed:
- Original MSI1.0.9 and private fullbinary/configbackup exist on SRV25. No destructive rollbackneeded because installation has not been attempted.
- Any future approved upgrade must compare currentconfig hash withbackup, verify MSIhash+Authenticode, preserve administrator access and configuration, inspect MSI exitcode/version/service/API, and record failure before any rollback. Never restore replay/revocation journals to an older state after liveVPNmutations; archive both states and review first.

Qualification status:
- Compilation/localcomponenttests do not establish nativeSRV25admission.
- No realTLS/mTLS client-server admission or L2/L3traffic transferred by Kermaria in this newcampaign yet.
- HA, updaterdelivery, RADIUS and otherprotocols remain independently unqualified.
- Mission remains active; MSI generation and navigation restoration do not satisfy the success criterion.

ContrÃ´les complÃ©mentaires : 27 contrÃ´les HTTP locaux et 7 fixtures strictes de DTO du host commercial ont rÃ©ussi avec authentification rÃ©elle (401 sans accÃ¨s, 403 origine Ã©trangÃ¨re, audit obligatoire, conflit de rÃ©vision, absence de mÃ©triques inventÃ©es). Ils utilisent une fixture indÃ©pendante sous `.codex`, et ne qualifient ni SRV-25 ni une connexion VPN. La tentative de lancement dâ€™une instance locale dÃ©diÃ©e Ã  la revue visuelle a Ã©tÃ© rejetÃ©e par la revue automatique avec `blocked by policy` ; cette commande nâ€™a pas Ã©tÃ© exÃ©cutÃ©e et aucun contournement nâ€™a Ã©tÃ© tentÃ©.

Le contrÃ´le CUA de la session RDP a Ã©tÃ© rÃ©tabli par rÃ©initialisation du noyau aprÃ¨s interruption de transport. La saisie de contrÃ´le non soumise a Ã©tÃ© effacÃ©e et le formulaire a Ã©tÃ© observÃ© propre. Lâ€™accÃ¨s authentifiÃ© nÃ©cessite la reconnexion de lâ€™utilisateur au compte existant ; aucune rÃ©initialisation du mot de passe nâ€™a Ã©tÃ© rÃ©alisÃ©e.

Dernier lot local : le parcours de transition dispose dâ€™une revue de deux minutes liÃ©e Ã  la session, revÃ©rifie la sÃ©lection publiÃ©e et la chaÃ®ne avant interruption, impose une marge de validitÃ© de 180 secondes et conserve les journaux anti-rejeu. La configuration peut Ãªtre restaurÃ©e seulement avant tentative de dÃ©marrage du nouveau moteur ; ensuite une revue manuelle est imposÃ©e. Ces chemins SCM ne sont pas qualifiÃ©s sur SRV-25.
