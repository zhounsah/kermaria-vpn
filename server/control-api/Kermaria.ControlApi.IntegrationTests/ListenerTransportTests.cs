using System.Text.Json;

internal static class ListenerTransportTests
{
    internal static void Run()
    {
        var tls = new ListenerDefinition("tls", true, "tls_tcp", "127.0.0.1", 443, "configured");
        var wss = tls with { Id = "wss", Type = "wss_data", Port = 8443 };
        var config = new ListenerConfig(1, 8, [tls, wss]);
        Check(ListenerContract.Valid(config, "LAB_ONLY"), "explicit WSS data type");
        Check(ListenerContract.ParseConfig(JsonSerializer.SerializeToUtf8Bytes(config), "LAB_ONLY") is not null, "WSS config round trip");
        Check(!ListenerContract.Valid(config with { Listeners = [tls, wss with { Port = 443 }] }, "LAB_ONLY"), "raw TLS and WSS cannot bind the same TCP port");
        Check(ListenerContract.Valid(config with { Listeners = [tls, tls with { Id = "legacy", Type = "quic_udp" }] }, "LAB_ONLY"), "legacy UDP and TCP can share a port number");
        Check(!ListenerContract.Valid(config with { Listeners = [tls, wss with { Type = "wss_management" }] }, "LAB_ONLY"), "management must not masquerade as a data listener");
        var rows = new[] {
            new { id = "wss", instance_id = "wss-epoch", type = "wss_data", bind = "127.0.0.1", port = 8443, state = "disabled",
                last_error = (string?)null, active_sessions = 0, frames_sent = 0, frames_received = 0, bytes_sent = 0, bytes_received = 0 }
        };
        var snapshot = JsonSerializer.SerializeToUtf8Bytes(new { version = 1, mode = "LAB_ONLY", organization_id = "org-lab", revision = 8,
            listeners = rows, configuration = config });
        Check(ListenerContract.ParseStatus(snapshot, "org-lab", "LAB_ONLY") is not null, "observed WSS type, no fabricated session");
        Check(ListenerContract.ParseStatus(snapshot, "other-org", "LAB_ONLY") is null, "organization binding preserved");
        Console.WriteLine("PASS: WSS data config/status, TCP collision, legacy UDP separation and organization guards (local contracts).");
    }
    private static void Check(bool condition, string reason) { if (!condition) throw new Exception(reason); }
}
