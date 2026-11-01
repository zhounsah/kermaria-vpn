# Phase 10 - IPC reel service Windows <-> miniport NDIS (LAB_ONLY)

## Cible strictement isolee
- Hyperviseur : `KERMARIA-SRV-01`; VM `KVP-P10-NDIS-TEST-01`; UUID Hyper-V `d581af1b-7270-4374-a5db-fe4f71283374`.
- UUID SMBIOS Windows distinct : `8D73FFA4-A138-4B68-9F42-E1D186FD6860`.
- vSwitch `vSwitch-KVP-P10-NDIS-TEST` Private sans connectivite production ; Secure Boot Off uniquement dans ce laboratoire, TESTSIGNING Yes, vTPM actif, HVCI observe inactif.
- Checkpoint avant installation du service : `PRE-SCM-KERMARIA-IPC-01`, UUID `c4b2afb4-999d-47a7-87e0-a51dd63bf0d9`.
- Miniport standard PnP version `0.0.1.2` ; `ROOT\NET\0000` PnP OK, carte `Ethernet 2`, MAC `7E-40-3C-AF-22-8E`, NetLuid `1689399649632256`, lien `Disconnected` attendu.

## Banc noyau / agent execute sous Windows
- Code du banc : `windows/client/Kermaria.Agent/LabKernelControlProbe.cs`, active exclusivement avec `KVPN_LAB_CONTROL_SELFTEST=LAB_ONLY`.
- Agent .NET 10 publie en mode autonome, EXE SHA-256 `80A9E5FCB4067A162749EEA4164713F97B25174BB2CB46424C455615B2ECA939`.
- Paquet ZIP de transfert SHA-256 `8BE64F6C284193C8C0658483D57EBF819F6A8F74BED14CD96642DA1BFF6317DA`. Aucun runtime installe a part dans la VM.
- Service SCM manuel `KermariaVpnLabAgent` sous LocalSystem, SID de service UNRESTRICTED, environnement par-service strictement LAB_ONLY.
- Sous le compte local KVPLabTest administrateur, CreateFileW sur le controle retourne `ERROR_ACCESS_DENIED (5)` : refus constate.
- Sous le vrai SID du service, SCM a execute KVI2, KVB1 et le test de refus TX/RX. Evenements Windows Application ID 0, horodates 11:47:40 CET : `service_start`, `kernel_ipc_probe`, `service_stop`.
- Resultat natif : `PASS luid=1689399649632256 generation=13379995653645514521 mac=7E403CAF228E exclusive=True data=Denied`. Retour SCM normal et service arrete, sans trafic.
- Preuve lue depuis les donnees des evenements (`Properties[0].Value`), pas leur champ `Message` : `probe-windows.json`.

## Driver Verifier (OneBoot) et limites
- Avant : aucune regle active. Active ensuite `verifier /standard /driver KermariaVpnLabScaffold.sys`, puis mode `oneboot` explicite avant redemarrage de la seule VM.
- Apres reboot a 11:53:52 CET : PnP OK, MAC identique, service noyau Running ; `verifier /query` montre `KermariaVpnLabScaffold.sys` charge et 3 allocations Special Pool reussies.
- Fenetre de controle observee : 0 evenement bugcheck/reboot anormal et 0 minidump recent. Ce resultat ne prouve pas absence de race NDIS/IRP.
- `verifier /querysettings` ne contient plus de cible persistante apres consommation du OneBoot ; la verification reste active pendant le demarrage courant.
- **Test SCM sous Verifier non execute** : une nouvelle commande de demarrage a ete bloquee par les controles d execution ; aucun contournement effectue.
- Etat exact de VM et resultats read-only : `verifier-oneboot.json`.

## Frontieres non validees
- Cet essai prouve un chemin de controle Windows et un premier demarrage du miniport sous Verifier, pas un chemin Ethernet.
- Les IOCTL TX_PULL et RX_PUSH sont volontairement denies. `KvpAdapterCandidateResolve` retourne toujours FALSE dans le candidat.
- Aucune trame NDIS vers QUIC, ni ARP/ping entre deux Windows, ni test HVCI/Secure Boot/Windows Server 2025.
- Ancien banc RX avec doublures ASan/UBSan execute et reussi dans WSL ; il ne remplace pas Driver Verifier.
- Build et publication Release de Kermaria.Agent reussis. Anciennes suites .NET distinctes non integralement reussies (dependances et interfaces obsoletes).
- La suite : qualification du cycle Pause/Halt et raccordement effectif TX/RX avec tests NDIS et interop QUIC, sans deblocage arbitraire du resolver.
- La VM reste de laboratoire avec rollback connu. Aucun outil de production, reseau, SoftEther ni autre VM modifie.
