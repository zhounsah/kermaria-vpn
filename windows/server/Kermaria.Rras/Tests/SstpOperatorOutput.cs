using System.Text.Json;
using Kermaria.Rras;

internal static class SstpOperatorOutput
{
    internal static string Format(SstpProjectionSnapshot snapshot, bool includeDetails)
    {
        bool available = snapshot.Status == SessionReadStatus.Available && snapshot.ErrorCode is null;
        return JsonSerializer.Serialize(new
        {
            state = snapshot.Status.ToString(),
            error = snapshot.ErrorCode,
            sstpDeviceRows = available ? snapshot.SstpDeviceRows : null,
            incompleteSstpRows = available ? snapshot.UnusableSstpDeviceRows : null,
            completeSstpEapIpv4 = available ? (int?)snapshot.Sessions.Count : null,
            authenticatedPrincipalAttested = false,
            admissionEnabled = false,
            // Explicit opt-in: these fields may contain personal and network data.
            reportedSessions = available && includeDetails ? snapshot.Sessions.Select(row => new
            {
                sessionId = row.SessionId,
                reportedUser = row.Identity.UserName,
                reportedDomain = row.Identity.LogonDomain,
                clientIp = row.ClientIp.ToString(),
                serverIp = row.ServerIp.ToString(),
                interfaceIndex = row.InterfaceIndex,
                startedAt = row.StartedAt,
                clientEapType = row.ClientEapType,
                clientInnerEapType = row.ClientInnerEapType
            }).ToArray() : null
        });
    }
}
