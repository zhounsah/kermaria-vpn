using System.Buffers.Binary;
using System.Text;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal static class OpenVpnWorkerChannelTests
{
    internal static async Task RunAsync()
    {
        var cert = new string('A', 64);
        var stage = new CommunityWorkerStage(Guid.NewGuid().ToString("D"), new string('B', 64), cert,
            "10.1.2.3", 30000);
        var candidate = new CommunityWorkerCandidate("candidate", new string('1', 32), 0, 0,
            cert, stage.AssignedIp, 42, 456);
        var active = new CommunityWorkerPeer("peer", 0, 0, cert, stage.AssignedIp, 42, 456, 8, 9);
        OpenVpnWorkerChannel.ValidateCandidate(stage, candidate);
        OpenVpnWorkerChannel.ValidatePeer(candidate, active, null);
        OpenVpnWorkerChannel.ValidatePeer(candidate, active with { ReceivedBytes = 10 }, active);
        Deny(() => OpenVpnWorkerChannel.ValidateCandidate(stage, candidate with { AssignedIp = "10.1.2.4" }));
        Deny(() => OpenVpnWorkerChannel.ValidatePeer(candidate, active with { ProcessCreationFiletime = 457 }, null));
        Deny(() => OpenVpnWorkerChannel.ValidatePeer(candidate, active with { ReceivedBytes = 7 }, active));
        var state = await OpenVpnWorkerChannel.ReadFrameAsync<CommunityWorkerState>(Frame("""{"state":"held"}"""), default);
        if (state.State != "held") throw new InvalidDataException("OpenVPN worker fixture state");
        await DenyAsync(() => OpenVpnWorkerChannel.ReadFrameAsync<CommunityWorkerState>(Frame("""{"state":"held","state":"peer"}"""), default));
        await DenyAsync(() => OpenVpnWorkerChannel.ReadFrameAsync<CommunityWorkerState>(new MemoryStream([0, 0, 0, 0]), default));
        await DenyAsync(() => OpenVpnWorkerChannel.ReadFrameAsync<CommunityWorkerState>(new MemoryStream([1, 128, 0, 0]), default));
        Console.WriteLine("PASS cadrage de flux OpenVPN, processus détenu et refus de dérive");
    }

    private static MemoryStream Frame(string json)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        var buffer = new byte[bytes.Length + 4];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, (uint)bytes.Length);
        bytes.CopyTo(buffer, 4);
        return new(buffer);
    }

    private static void Deny(Action step)
    {
        try { step(); }
        catch (UnauthorizedAccessException) { return; }
        throw new InvalidOperationException("Reçu Community divergent accepté.");
    }

    private static async Task DenyAsync(Func<Task> step)
    {
        try { await step(); }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidDataException) { return; }
        throw new InvalidOperationException("Trame Community divergente acceptée.");
    }
}
