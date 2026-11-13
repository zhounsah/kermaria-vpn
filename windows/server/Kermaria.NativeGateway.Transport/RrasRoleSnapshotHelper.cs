using System.Runtime.InteropServices;
using Kermaria.Rras;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.NativeGateway.Transport;

public sealed record RrasNativePortMarker(string DeviceType, string MediaName, string DeviceName, uint Condition);
public sealed record RrasRoleSnapshot(IReadOnlyList<RrasNativePortMarker> Ports, int ConnectionCount, DateTimeOffset ObservedAt);

/// <summary>Read-only targeted MPR inventory. Never selects a policy from a client assertion.</summary>
public static class RrasRoleSnapshotHelper
{
    public static RrasL2tpNativePortPolicy DiscoverL2tpPortPolicy(RrasTransportPlan plan)
    {
        var snapshot=Read(plan);
        if(snapshot.ConnectionCount!=0)throw new InvalidOperationException("Découverte réservée au rôle sans connexion.");
        var rows=snapshot.Ports.Where(p=>string.Equals(p.DeviceType,"vpn",StringComparison.OrdinalIgnoreCase)&&
            string.Equals(p.MediaName,"l2tp",StringComparison.OrdinalIgnoreCase)).ToArray();
        if(rows.Length!=1||string.IsNullOrWhiteSpace(rows[0].DeviceName))throw new InvalidOperationException("Un unique port MPR vpn/L2TP configuré requis ; aucun marqueur substitué.");
        return new(rows[0].DeviceType,rows[0].MediaName,rows[0].DeviceName);
    }
    public static unsafe RrasRoleSnapshot Read(RrasTransportPlan plan)
    {
        if(!OperatingSystem.IsWindowsVersionAtLeast(6,1))throw new PlatformNotSupportedException("Windows RRAS requis.");
        new WindowsRrasLifecyclePlatform().CheckLocalMachine(plan);
        var connections = new NativeRrasConnectionReader().Read();
        if (connections.ReadFailure is not null || connections.Projection.Status != SessionReadStatus.Available)
            throw new InvalidOperationException("Inventaire MPR des connexions indisponible.");
        nint server = 0; byte* buffer = null;
        try
        {
            uint error = PInvoke.MprAdminServerConnect(default(PWSTR), &server);
            if (error != 0 || server == 0) throw new InvalidOperationException($"MPR server ({error}).");
            uint count = 0, total = 0, resume = 0;
            error = PInvoke.MprAdminPortEnum(server, 0, default(HANDLE), &buffer, 4 * 1024 * 1024, &count, &total, &resume);
            if (error != 0 || count != total || count > 4096 || count > 0 && buffer == null)
                throw new InvalidOperationException($"MPR ports incomplets ({error}).");
            var result = new List<RrasNativePortMarker>(); var handles = new HashSet<nint>();
            for (int i=0;i<count;i++)
            {
                var row=((RAS_PORT_0*)buffer)[i];
                if ((nint)row.hPort == 0 || !handles.Add(row.hPort)) throw new InvalidDataException("Port MPR ambigu.");
                result.Add(new(Text(row.wszDeviceType.AsSpan()), Text(row.wszMediaName.AsSpan()), Text(row.wszDeviceName.AsSpan()), (uint)row.dwPortCondition));
            }
            return new(result.AsReadOnly(), connections.Projection.Sessions.Count, DateTimeOffset.UtcNow);
        }
        finally { if(buffer!=null)PInvoke.MprAdminBufferFree(buffer);if(server!=0)PInvoke.MprAdminServerDisconnect(server); }
    }
    public static RrasL2tpNativePortPolicy SelectExactPolicy(RrasRoleSnapshot snapshot, string approvedDeviceName)
    {
        var markers=snapshot.Ports.Where(p=>p.DeviceName==approvedDeviceName).Select(p=>(p.DeviceType,p.MediaName,p.DeviceName)).Distinct().ToArray();
        if(markers.Length!=1)throw new InvalidDataException("Marqueurs MPR absents ou ambigus.");
        return new(markers[0].DeviceType,markers[0].MediaName,markers[0].DeviceName);
    }
    private static string Text(ReadOnlySpan<char> text)
    {int n=text.IndexOf('\0');if(n<0)throw new InvalidDataException("Texte MPR invalide.");foreach(char c in text[..n])if(char.IsControl(c)||char.IsSurrogate(c))throw new InvalidDataException("Texte MPR invalide.");return text[..n].ToString();}
}
