using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Rras;

internal enum SstpReceiptStatus
{
    InvalidReceipt,
    ClientWitnessUnavailable,
    ClientProjectionIncomplete,
    RrasUnavailable,
    RrasDetailsMissing,
    RrasSessionMissing,
    ClientIpMismatch,
    ServerIpMismatch,
    ClientEapTypeMismatch,
    ConsistentProjection
}

internal readonly record struct SstpReceiptCheck(SstpReceiptStatus Status, uint? RrasError = null);

internal static class SstpOperatorOutput
{
    private const int MaxReceiptCharacters = 1024 * 1024;
    private static readonly JsonSerializerOptions ReceiptOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };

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

    internal static SstpReceiptCheck CheckReceipt(TextReader reader)
    {
        var buffer = new char[MaxReceiptCharacters + 1];
        int length = reader.ReadBlock(buffer, 0, buffer.Length);
        if (length == buffer.Length)
            return new(SstpReceiptStatus.InvalidReceipt);

        try
        {
            var receipt = JsonSerializer.Deserialize<CorrelationReceipt>(buffer.AsSpan(0, length), ReceiptOptions);
            return CheckReceipt(receipt);
        }
        catch (JsonException)
        {
            return new(SstpReceiptStatus.InvalidReceipt);
        }
    }

    internal static string FormatReceiptCheck(SstpReceiptCheck check) => JsonSerializer.Serialize(new
    {
        state = check.Status.ToString(),
        rrasError = check.RrasError,
        sessionLinkAttested = false,
        authenticatedPrincipalAttested = false,
        admissionEnabled = false
    });

    private static SstpReceiptCheck CheckReceipt(CorrelationReceipt? receipt)
    {
        if (receipt is not { Client: { } client, Rras: { } rras } || receipt.RrasSessionId == Guid.Empty ||
            rras.AuthenticatedPrincipalAttested || rras.AdmissionEnabled)
            return new(SstpReceiptStatus.InvalidReceipt);
        if (client.Status != "Observed")
            return new(SstpReceiptStatus.ClientWitnessUnavailable);
        if (client.RasHandle is 0 or -1 || client.EntryId == Guid.Empty || client.CorrelationId == Guid.Empty ||
            client.ClientEapType is 0 or > 255 || !IsIpv4(client.ClientIp))
            return new(SstpReceiptStatus.InvalidReceipt);
        if (client.ServerIp is null)
            return new(SstpReceiptStatus.ClientProjectionIncomplete);
        if (!IsIpv4(client.ServerIp) || client.ClientIp == client.ServerIp)
            return new(SstpReceiptStatus.InvalidReceipt);

        if (rras.State == nameof(SessionReadStatus.Unavailable) &&
            rras is { SstpDeviceRows: null, IncompleteSstpRows: null, CompleteSstpEapIpv4: null, ReportedSessions: null })
            return new(SstpReceiptStatus.RrasUnavailable, rras.Error);
        if (rras.State != nameof(SessionReadStatus.Available) || rras.Error is not null ||
            rras.SstpDeviceRows is not >= 0 || rras.IncompleteSstpRows is not >= 0 || rras.CompleteSstpEapIpv4 is not >= 0 ||
            rras.SstpDeviceRows - rras.IncompleteSstpRows != rras.CompleteSstpEapIpv4)
            return new(SstpReceiptStatus.InvalidReceipt);
        if (rras.ReportedSessions is not { } rows)
            return new(SstpReceiptStatus.RrasDetailsMissing);
        if (rows.Length != rras.CompleteSstpEapIpv4)
            return new(SstpReceiptStatus.InvalidReceipt);

        // The operator selects a RRAS row. The client's RAS correlation GUID is a different field.
        RrasRow? selected = null;
        var ids = new HashSet<Guid>();
        foreach (var row in rows)
        {
            if (row is null || row.SessionId == Guid.Empty || !ids.Add(row.SessionId) ||
                !IsIpv4(row.ClientIp) || !IsIpv4(row.ServerIp) || row.ClientIp == row.ServerIp ||
                row.ClientEapType is 0 or > 255)
                return new(SstpReceiptStatus.InvalidReceipt);
            if (row.SessionId == receipt.RrasSessionId)
                selected = row;
        }
        if (selected is null)
            return new(SstpReceiptStatus.RrasSessionMissing);
        if (selected.ClientIp != client.ClientIp)
            return new(SstpReceiptStatus.ClientIpMismatch);
        if (selected.ServerIp != client.ServerIp)
            return new(SstpReceiptStatus.ServerIpMismatch);
        if (selected.ClientEapType != client.ClientEapType)
            return new(SstpReceiptStatus.ClientEapTypeMismatch);
        return new(SstpReceiptStatus.ConsistentProjection);
    }

    private static bool IsIpv4(string? text) =>
        IPAddress.TryParse(text, out var address) && address.AddressFamily == AddressFamily.InterNetwork &&
        text == address.ToString() && address.GetAddressBytes()[0] is not (0 or 127 or >= 224);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    private sealed record CorrelationReceipt(ClientRow? Client, Guid RrasSessionId, RrasSnapshot? Rras);

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    private sealed record ClientRow(string Status, long RasHandle, Guid EntryId, Guid CorrelationId,
        string? ClientIp, string? ServerIp, uint ClientEapType);

    private sealed record RrasSnapshot(string State, uint? Error, int? SstpDeviceRows, int? IncompleteSstpRows,
        int? CompleteSstpEapIpv4, bool AuthenticatedPrincipalAttested, bool AdmissionEnabled, RrasRow?[]? ReportedSessions);

    // User/domain, the RRAS interface index and PEAP's inner method have no counterpart in this comparison.
    private sealed record RrasRow(Guid SessionId, string? ClientIp, string? ServerIp, uint ClientEapType);
}
