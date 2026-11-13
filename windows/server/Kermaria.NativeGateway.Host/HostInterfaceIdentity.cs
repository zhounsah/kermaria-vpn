using System.ComponentModel;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;

namespace Kermaria.NativeGateway.Host;

internal static class HostInterfaceIdentity
{
    internal static void Ensure(ulong luid, Guid guid)
    {
        if (luid == 0 || guid == Guid.Empty || ConvertInterfaceLuidToGuid(in luid, out var actual) != 0 || actual != guid) throw new UnauthorizedAccessException("Interface native remplacée/disparue.");
    }
    internal static unsafe void EnableOwnedForwarding(NativeHostCryptoBinding proof)
    {
        Ensure(proof.InterfaceLuid, proof.InterfaceGuid);
        MIB_IF_ROW2 identity = default; identity.InterfaceLuid.Value = proof.InterfaceLuid;
        uint error = (uint)PInvoke.GetIfEntry2(&identity); if(error != 0) throw new Win32Exception((int)error);
        uint expected = proof.Protocol == "wireguard" ? 53u : 23u;
        if(identity.InterfaceGuid != proof.InterfaceGuid || identity.Type != expected || !proof.CreatedAfterStage) throw new UnauthorizedAccessException("Forwarding refusé hors interface native détenue.");
        MIB_IPINTERFACE_ROW row = default; PInvoke.InitializeIpInterfaceEntry(&row);
        row.Family = ADDRESS_FAMILY.AF_INET; row.InterfaceLuid.Value = proof.InterfaceLuid;
        error = (uint)PInvoke.GetIpInterfaceEntry(&row); if(error != 0) throw new Win32Exception((int)error);
        if(!row.ForwardingEnabled) { row.ForwardingEnabled = true; Ensure(proof.InterfaceLuid, proof.InterfaceGuid); error = (uint)PInvoke.SetIpInterfaceEntry(&row); if(error != 0) throw new Win32Exception((int)error); }
        Ensure(proof.InterfaceLuid, proof.InterfaceGuid);
    }
    internal static unsafe void VerifyOwnedForwarding(NativeHostCryptoBinding proof)
    {
        Ensure(proof.InterfaceLuid, proof.InterfaceGuid);
        MIB_IPINTERFACE_ROW row = default; PInvoke.InitializeIpInterfaceEntry(&row); row.Family = ADDRESS_FAMILY.AF_INET; row.InterfaceLuid.Value = proof.InterfaceLuid;
        uint error = (uint)PInvoke.GetIpInterfaceEntry(&row);
        if(error != 0 || !row.ForwardingEnabled) throw new UnauthorizedAccessException("Forwarding de l'interface native perdu.");
    }
    internal static Guid ReadGuid(ulong luid) { uint error=ConvertInterfaceLuidToGuid(in luid,out var guid); if(error!=0||guid==Guid.Empty)throw new UnauthorizedAccessException("GUID natif indisponible.");return guid; }
    [DllImport("iphlpapi.dll", ExactSpelling=true)] private static extern uint ConvertInterfaceLuidToGuid(in ulong luid,out Guid guid);
}

