using System.ComponentModel;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Kermaria.Rras;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.NativeGateway.Transport;

[SupportedOSPlatform("windows6.1")]
public sealed class WindowsRrasLifecyclePlatform : IRrasLifecyclePlatform
{
    private RrasTransportPlan? checkedPlan;
    public void CheckLocalMachine(RrasTransportPlan plan)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 1) || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            WindowsIdentity.GetCurrent().User?.Value != "S-1-5-18" || Environment.MachineName != plan.ServerMachineName)
            throw new UnauthorizedAccessException("Contexte serveur SYSTEM local inattendu.");
        using var query = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        using var rows = query.Get();
        var values = rows.Cast<ManagementObject>().ToArray();
        try
        {
            if (values.Length != 1 || !Guid.TryParse(values[0]["UUID"]?.ToString(), out var id) || id != plan.ServerSmbiosId)
                throw new UnauthorizedAccessException("UUID serveur inattendu.");
        }
        finally { foreach (var row in values) row.Dispose(); }
        WindowsLocalSamAccounts.RefuseDomainController();
        checkedPlan = plan;
    }
    public BorrowedNatObservation? ReadBorrowedNat(string name)
    {
        // Read-only CIM query. No NAT creation, modification, deletion, lease or reference count.
        using var query = new ManagementObjectSearcher(new ManagementScope(@"\\.\root\StandardCimv2"),
            new ObjectQuery("SELECT * FROM MSFT_NetNat"), new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(2), ReturnImmediately = false });
        using var rows = query.Get();
        BorrowedNatObservation? found = null;
        foreach (ManagementObject row in rows)
        {
            using (row)
            {
                if (!string.Equals(row["Name"]?.ToString(), name, StringComparison.Ordinal)) continue;
                if (found is not null) throw new InvalidDataException("NAT emprunté ambigu.");
                found = new(name, row["InternalIPInterfaceAddressPrefix"]?.ToString() ?? "", row["Active"] is true);
            }
        }
        return found;
    }
    public CreatedLocalSamAccount CreateLocalAccount(Guid leaseId, DateTimeOffset expiresAt) { Guard(); return WindowsLocalSamAccounts.Create(leaseId, expiresAt); }
    public void RenewLocalAccount(LocalSamAccount account, DateTimeOffset expiresAt) { Guard(); WindowsLocalSamAccounts.Renew(account, expiresAt); }
    public void DisableLocalAccount(LocalSamAccount account) { Guard(); WindowsLocalSamAccounts.SetFlags(account, disabled: true); }
    public void DeleteLocalAccount(LocalSamAccount account) { Guard(); WindowsLocalSamAccounts.Delete(account); }
    private void Guard() => CheckLocalMachine(checkedPlan ?? throw new UnauthorizedAccessException("Cible locale non vérifiée."));
    public IReadOnlyList<RrasConnectionEvidence> ReadConnections()
    {
        var snapshot = new NativeRrasConnectionReader().Read();
        if (snapshot.ReadFailure is not null || snapshot.Projection.Status != SessionReadStatus.Available) throw new InvalidDataException("Collecte native RRAS indisponible.");
        return snapshot.NativeDetails.Select(d =>
        {
            var p = snapshot.Projection.Sessions.Single(r => r.SessionId == d.SessionId);
            return new RrasConnectionEvidence(d.SessionId, p.Identity, d.ClientAddress?.ToString(), d.ServerAddress?.ToString(),
                d.ProjectionType, p.RawFlags, p.RawQuarantineState, d.ResolvedInterface?.Luid, d.CoordinatesStatus)
            {
                TransportRemoteEndpoint = d.TransportRemoteEndpoint, TransportLocalEndpoint = d.TransportLocalEndpoint,
                AuthenticationProtocol = d.AuthenticationProtocol, EncryptionMethod = d.EncryptionMethod,
                ConnectionDurationSeconds = d.ConnectionDurationSeconds, ObservedAt = snapshot.CapturedAt,
                InterfaceGuid = d.ResolvedInterface?.InterfaceId, NativePort = d.NativePort,
                PppLocalAuthenticationProtocol = d.PppLocalAuthenticationProtocol, PppLocalAuthenticationData = d.PppLocalAuthenticationData,
                PppRemoteAuthenticationProtocol = d.PppRemoteAuthenticationProtocol, PppRemoteAuthenticationData = d.PppRemoteAuthenticationData,
                PppLcpError = d.PppLcpError
            };
        }).ToArray();
    }

    public unsafe void DisconnectOwnedConnection(Guid sessionId, RrasReportedIdentity? expectedIdentity)
    {
        Guard();
        if (sessionId == Guid.Empty) throw new ArgumentException("GUID RRAS requis.");
        nint server = 0;
        try
        {
            Check(PInvoke.MprAdminServerConnect(default(PWSTR), &server), "Connexion au serveur RRAS local");
            if (server == 0) throw new InvalidDataException("Handle serveur RRAS absent.");
            nint connection = FindConnection(server, sessionId, expectedIdentity);
            if (connection == 0) return;
            byte* buffer = null;
            try
            {
                uint count = 0, total = 0, resume = 0;
                Check(PInvoke.MprAdminPortEnum(server, 0, new HANDLE(connection), &buffer, 1024 * 1024, &count, &total, &resume), "Ports de la connexion RRAS détenue");
                if (count != total || count > 64 || count != 0 && buffer == null) throw new InvalidDataException("Page de ports incomplète.");
                var ports = new HashSet<nint>();
                for (int i = 0; i < count; i++)
                {
                    var port = ((RAS_PORT_0*)buffer)[i];
                    if ((nint)port.hConnection != connection || (nint)port.hPort == 0 || (nint)port.hPort == -1 || !ports.Add(port.hPort))
                        throw new InvalidDataException("Port RRAS ambigu ; suppression refusée.");
                }
                foreach (var port in ports)
                {
                    // Recheck GUID/identity before each effect. Native handles still have no conditional-disconnect token.
                    if (FindConnection(server, sessionId, expectedIdentity) != connection) throw new InvalidOperationException("Connexion RRAS modifiée avant fermeture.");
                    Check(PInvoke.MprAdminPortDisconnect(server, new HANDLE(port)), "Fermeture du port RRAS détenu");
                }
            }
            finally { if (buffer != null) PInvoke.MprAdminBufferFree(buffer); }
        }
        finally { if (server != 0) PInvoke.MprAdminServerDisconnect(server); }
    }
    private static unsafe nint FindConnection(nint server, Guid sessionId, RrasReportedIdentity? identity)
    {
        RAS_CONNECTION_EX* buffer = null;
        try
        {
            var header = NativeRrasConnectionReader.Header();
            uint count = 0, total = 0;
            Check(PInvoke.MprAdminConnectionEnumEx(server, &header, 4 * 1024 * 1024, &count, &total, &buffer, null), "Relecture du GUID RRAS détenu");
            if (count != total || count > 4096 || count != 0 && buffer == null) throw new InvalidDataException("Page RRAS incomplète.");
            var handles = new HashSet<nint>(); var ids = new HashSet<Guid>();
            nint found = 0;
            for (int i = 0; i < count; i++)
            {
                var row = buffer[i];
                if (!NativeRrasConnectionReader.ValidRow(row, handles, ids)) throw new InvalidDataException("Ligne RRAS invalide.");
                if (row.guid != sessionId) continue;
                if (identity is not null && (NativeRrasConnectionReader.Text(row.wszUserName.AsSpan()) != identity.UserName ||
                    NativeRrasConnectionReader.Text(row.wszLogonDomain.AsSpan()) != identity.LogonDomain)) throw new UnauthorizedAccessException("Identité technique RRAS modifiée.");
                found = row.hConnection;
            }
            return found;
        }
        finally { if (buffer != null) PInvoke.MprAdminBufferFree(buffer); }
    }
    private static void Check(uint error, string operation) { if (error != 0) throw new Win32Exception((int)error, operation); }
}
