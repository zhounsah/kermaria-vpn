using System.ComponentModel;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;

namespace Kermaria.NativeGateway.Host;

internal static class HostInterfaceIdentity
{
    private const uint WindowsVirtualInterface = 53;
    private const uint WindowsPppInterface = 23;

    internal static void Ensure(ulong luid, Guid guid)
    {
        if (luid == 0 || guid == Guid.Empty || ConvertInterfaceLuidToGuid(in luid, out var actual) != 0 || actual != guid) throw new UnauthorizedAccessException("Interface native remplacée/disparue.");
    }
    internal static ulong ReadLuid(Guid guid)
    {
        uint error = ConvertInterfaceGuidToLuid(in guid, out ulong luid);
        if (error != 0) throw new Win32Exception((int)error);
        Ensure(luid, guid);
        return luid;
    }

    internal static void VerifyWintun(Guid guid) => EnsureType(ReadLuid(guid), guid, WindowsVirtualInterface);

    private static unsafe void EnsureType(ulong luid, Guid guid, uint expected)
    {
        Ensure(luid, guid);
        MIB_IF_ROW2 identity = default;
        identity.InterfaceLuid.Value = luid;
        uint error = (uint)PInvoke.GetIfEntry2(&identity);
        if (error != 0) throw new Win32Exception((int)error);
        if (identity.InterfaceGuid != guid || identity.Type != expected)
            throw new UnauthorizedAccessException("Type d'interface native inattendu.");
    }

    internal static bool EnableOwnedForwarding(NativeHostCryptoBinding proof)
    {
        if (!proof.CreatedAfterStage) throw new UnauthorizedAccessException("Forwarding refusé hors interface native détenue.");
        uint expected = proof.Protocol == "wireguard" || proof.UsesWintun ? WindowsVirtualInterface : WindowsPppInterface;
        EnsureType(proof.InterfaceLuid, proof.InterfaceGuid, expected);
        return SetForwarding(proof, true);
    }

    internal static void RestoreWintunForwarding(NativeHostCryptoBinding proof)
    {
        if (!proof.UsesWintun) throw new UnauthorizedAccessException("Interface Wintun requise.");
        EnsureType(proof.InterfaceLuid, proof.InterfaceGuid, WindowsVirtualInterface);
        SetForwarding(proof, false);
    }

    private static unsafe bool SetForwarding(NativeHostCryptoBinding proof, bool enabled)
    {
        MIB_IPINTERFACE_ROW row = default; PInvoke.InitializeIpInterfaceEntry(&row);
        row.Family = ADDRESS_FAMILY.AF_INET; row.InterfaceLuid.Value = proof.InterfaceLuid;
        uint error = (uint)PInvoke.GetIpInterfaceEntry(&row);
        if (error != 0) throw new Win32Exception((int)error);
        if (row.ForwardingEnabled == enabled) return false;
        row.ForwardingEnabled = enabled;
        Ensure(proof.InterfaceLuid, proof.InterfaceGuid);
        error = (uint)PInvoke.SetIpInterfaceEntry(&row);
        if (error != 0) throw new Win32Exception((int)error);
        return true;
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
    [DllImport("iphlpapi.dll", ExactSpelling=true)] private static extern uint ConvertInterfaceGuidToLuid(in Guid guid,out ulong luid);
}

