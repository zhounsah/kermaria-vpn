# Références techniques à utiliser et vérifier pendant le développement

Documentation Microsoft officielle :
- Pilote NDIS Virtual Miniport, sample **non destiné à la production** (05/2026) : https://learn.microsoft.com/en-us/samples/microsoft/windows-driver-samples/ndis-virtual-miniport-driver/
- Windows networking driver samples : https://learn.microsoft.com/en-us/windows-hardware/drivers/samples/networking-driver-samples
- NetAdapterCx, version KMDF / UMDF : https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/
- Version overview / systèmes compatibles : https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/netadaptercx-version-overview
- Options de signature Microsoft pilotes : https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings
- Politique de signature Windows en 2026 : https://support.microsoft.com/en-us/windows/hardware/drivers/the-windows-driver-policy
- `Set-VMNetworkAdapter` : MAC spoofing et garde DHCP/Router : https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmnetworkadapter?view=windowsserver2025-ps
- Hyper-V `Set-VMNetworkAdapterVlan` : https://learn.microsoft.com/fr-fr/windows-server/virtualization/hyper-v/get-started/create-a-virtual-switch-for-hyper-v-virtual-machines
- Windows Server 2025 et RRAS, support protocoles : https://learn.microsoft.com/en-us/windows-server/remote/remote-access/get-started-install-ras-as-vpn?tabs=servermgr

SoftEther (comportement de référence, pas permission de copier son code) :
- Fonctionnement Local Bridges : https://www.softether.org/4-docs/1-manual/3/3.6_Local_Bridges
- Caveat mode promiscuous / VM : https://www.softether.org/4-docs/2-howto/2.VPN_for_Cloud/2.Join_a_Cloud_VM_into_LAN

Protocoles :
- RFC 9221 QUIC DATAGRAM : https://www.rfc-editor.org/rfc/rfc9221
- RFC 9000 QUIC : https://www.rfc-editor.org/rfc/rfc9000
- RFC 8446 TLS 1.3 : https://www.rfc-editor.org/rfc/rfc8446
- RFC 7296 IKEv2 : https://www.rfc-editor.org/rfc/rfc7296
- Rust Quinn : https://github.com/quinn-rs/quinn

**À clarifier par essais**, sans supposer : intégration Windows Server 2025 des pilotes conçus pour Windows 11 24H2, comportement de bridges Hyper-V en vNIC VLAN access/trunk, ressources VM, ports de SoftEther, nombre d'IPv4 WAN, compatibilité IKEv2 serveur propriétaire, licences de dépendances.
