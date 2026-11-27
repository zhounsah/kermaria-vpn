using System.Net;
using System.Text;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;

// Administration-only provider. It never participates in the admission or lease broker.
internal sealed class NativeProtocolRecipe
{
    private const string Command = "kermaria-native-protocols-v1";
    private static readonly string[] Protocols = ["ikev2", "l2tp_ipsec"];
    private sealed record Settings(string Schema, string Host, int Port, string User, Guid ServerMachineId,
        string Organization, string Hub, DateTimeOffset ExpiresAt);

    private readonly string identity;
    private readonly string knownHosts;
    private readonly Settings settings;

    private NativeProtocolRecipe(string folder, Settings settings)
    {
        identity = Path.Combine(folder, "control_key");
        knownHosts = Path.Combine(folder, "known_hosts");
        StorageSecurity.Verify(identity, true);
        StorageSecurity.Verify(knownHosts, true);
        this.settings = settings;
    }

    internal static NativeProtocolRecipe? Read(string root, ConfigurationStore store)
    {
        string folder = Path.Combine(root, "native-protocol-recipe");
        string path = Path.Combine(folder, "connection.json");
        if (!File.Exists(path)) return null;
        StorageSecurity.Verify(path, true);
        using var config = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (config.Length is < 1 or > 4096) throw new InvalidDataException("Invalid native recipe settings size");
        byte[] data = new byte[(int)config.Length];
        config.ReadExactly(data);
        var settings = ManagedNativeContract.Read<Settings>(data);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (settings.Schema != "kermaria-native-protocol-recipe-v1" || settings.ServerMachineId == Guid.Empty ||
            !IsPrivateIPv4(settings.Host) || settings.Port is < 1 or > 65535 ||
            settings.User is not { Length: > 0 and <= 32 } || settings.User != settings.User.ToLowerInvariant() ||
            !(char.IsAsciiLetterLower(settings.User[0]) || settings.User[0] == '_') || !ManagedNativeContract.Id(settings.User) ||
            !ManagedNativeContract.Id(settings.Organization) || !ManagedNativeContract.Id(settings.Hub) ||
            settings.ExpiresAt <= now || settings.ExpiresAt > now.AddDays(7) ||
            !store.Read().Hubs.Any(hub => hub.Id == settings.Hub && hub.OrganizationId == settings.Organization))
            throw new InvalidDataException("Invalid native recipe gateway scope, address or expiry");
        return new NativeProtocolRecipe(folder, settings);
    }

    internal async Task<NativeBackendReply> Call(NativeBackendRequest request, TimeSpan timeout, CancellationToken stop)
    {
        if (request.Operation is not ("protocols" or "set-protocols") || request.Context is not null || request.LeaseId != Guid.Empty)
            throw new InvalidDataException("The recipe gateway only accepts protocol administration");
        if (request.EnabledProtocols?.Except(Protocols, StringComparer.Ordinal).Any() == true)
            return new(false, "native-protocol-not-provisioned");
        using var document = await CommercialIpsecRuntime.InvokePinnedSsh(settings.Host, settings.Port, settings.User,
            identity, knownHosts, Command, subsystem: false, request, ManagedNativeContract.Json, timeout, stop);
        var reply = ManagedNativeContract.Read<NativeBackendReply>(Encoding.UTF8.GetBytes(document.RootElement.GetRawText()));
        if (reply.Stage is not null || reply.ClientIp is not null || reply.PeerIp is not null || reply.InterfaceLuid is not null)
            throw new InvalidDataException("Invalid native recipe administration response");
        if (reply.Success)
            EngineProvisionApi.VerifyProtocolSelection(reply, settings.ServerMachineId, settings.Organization, settings.Hub, Protocols);
        return reply;
    }

    private static bool IsPrivateIPv4(string? input)
    {
        if (!IPAddress.TryParse(input, out var address) || address.ToString() != input) return false;
        return address.GetAddressBytes() is [10, _, _, _] or [172, >= 16 and <= 31, _, _] or [192, 168, _, _];
    }
}
