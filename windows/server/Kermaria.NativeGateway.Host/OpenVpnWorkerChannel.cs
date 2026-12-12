using System.Diagnostics;
using System.Security.Cryptography;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal sealed record CommunityWorkerStage(string LeaseId, string StageSecretSha256,
    string PeerCertificateSha256, string AssignedIp, uint LifetimeMs);
internal sealed record CommunityWorkerOpen(CommunityWorkerStage Stage, CommunityWorkerPackage Package,
    string ProfileFile, string Listen, string Gateway, byte PrefixLength, string TapGuid,
    string LocalCertificateThumbprint, CommunityWorkerPublicFile ClientCa, CommunityWorkerPublicFile ClientCrl);
internal sealed record CommunityWorkerState(string State);
internal sealed record CommunityWorkerCandidate(string State, string Challenge, uint ClientId, uint KeyId,
    string PeerCertificateSha256, string AssignedIp, uint ProcessId, ulong ProcessCreationFiletime);
internal sealed record CommunityWorkerPeer(string State, uint ClientId, uint KeyId, string PeerCertificateSha256,
    string AssignedIp, uint ProcessId, ulong ProcessCreationFiletime, ulong ReceivedBytes, ulong SentBytes);

// Parent half of the same private framed stdio contract as the optional
// Community worker. This class is never registered as a gateway provider alone.
internal sealed class OpenVpnWorkerChannel : IAsyncDisposable
{
    private readonly Process worker;
    private readonly FileStream binaryPin;
    private readonly CommunityWorkerStage stage;
    private readonly Guid interfaceId;
    private readonly Task stderr;
    private CommunityWorkerCandidate? waiting;
    private CommunityWorkerPeer? current;
    private bool closed;

    private OpenVpnWorkerChannel(Process worker, FileStream binaryPin, CommunityWorkerOpen request)
    {
        this.worker = worker;
        this.binaryPin = binaryPin;
        stage = request.Stage;
        interfaceId = Guid.ParseExact(request.TapGuid, "D");
        stderr = worker.StandardError.BaseStream.CopyToAsync(Stream.Null);
    }

    private Stream Input => worker.StandardInput.BaseStream;
    private Stream Output => worker.StandardOutput.BaseStream;

    internal static async Task<OpenVpnWorkerChannel> StartAsync(string executable, string sha256,
        CommunityWorkerOpen request, CancellationToken cancellationToken)
    {
        HostStateSecurity.PrivatePath(executable, false);
        if (!ManagedNativeContract.Hash(sha256) || !Guid.TryParseExact(request.TapGuid, "D", out var guid) || guid == Guid.Empty)
            throw Refused();
        var image = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read);
        OpenVpnWorkerChannel? channel = null;
        Process? process = null;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(image), Convert.FromHexString(sha256)))
                throw Refused();
            var start = new ProcessStartInfo(executable)
            {
                UseShellExecute = false, CreateNoWindow = true,
                WorkingDirectory = Environment.SystemDirectory,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            start.Environment.Clear();
            start.Environment["SystemRoot"] = Path.GetDirectoryName(Environment.SystemDirectory)!;
            start.Environment["PATH"] = Environment.SystemDirectory;
            start.ArgumentList.Add("--community-peer-worker");
            limit.Token.ThrowIfCancellationRequested();
            process = Process.Start(start) ?? throw Refused();
            channel = new(process, image, request);
            await CommunityWorkerFrames.WriteAsync(channel.Input, request, limit.Token).ConfigureAwait(false);
            if ((await CommunityWorkerFrames.ReadAsync<CommunityWorkerState>(channel.Output, limit.Token).ConfigureAwait(false)).State != "held")
                throw Refused();
            return channel;
        }
        catch
        {
            if (channel is not null) await channel.DisposeAsync().ConfigureAwait(false);
            else
            {
                if (process is not null)
                {
                    if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync().ConfigureAwait(false); }
                    process.Dispose();
                }
                image.Dispose();
            }
            throw;
        }
    }

    internal async Task<CommunityWorkerCandidate> WaitForCandidateAsync(CancellationToken token)
    {
        if (closed || waiting is not null || current is not null) throw Refused();
        await CommunityWorkerFrames.WriteAsync(Input, new { operation = "admit" }, token).ConfigureAwait(false);
        var candidate = await CommunityWorkerFrames.ReadAsync<CommunityWorkerCandidate>(Output, token).ConfigureAwait(false);
        ValidateCandidate(stage, candidate);
        waiting = candidate;
        return candidate;
    }

    // The caller supplies generation-specific interface evidence and invokes
    // the real bootstrap permit check before this acknowledgment is written.
    internal async Task<CommunityWorkerPeer> AcknowledgeBootstrapAsync(Guid observedInterfaceId,
        ulong observedLuid, Action verifyEffectiveBootstrap, CancellationToken token)
    {
        if (closed || waiting is not { } candidate || observedInterfaceId != interfaceId || observedLuid == 0)
            throw Refused();
        verifyEffectiveBootstrap();
        await CommunityWorkerFrames.WriteAsync(Input, new
        {
            operation = "bootstrap", challenge = candidate.Challenge, leaseId = stage.LeaseId,
            interfaceGuid = observedInterfaceId.ToString("D"), interfaceLuid = observedLuid
        }, token).ConfigureAwait(false);
        var peer = await CommunityWorkerFrames.ReadAsync<CommunityWorkerPeer>(Output, token).ConfigureAwait(false);
        ValidatePeer(candidate, peer, null);
        current = peer;
        return peer;
    }

    internal async Task<CommunityWorkerPeer> ObserveAsync(CancellationToken token)
    {
        if (closed || waiting is not { } candidate || current is not { } previous) throw Refused();
        await CommunityWorkerFrames.WriteAsync(Input, new { operation = "observe" }, token).ConfigureAwait(false);
        var peer = await CommunityWorkerFrames.ReadAsync<CommunityWorkerPeer>(Output, token).ConfigureAwait(false);
        ValidatePeer(candidate, peer, previous);
        current = peer;
        return peer;
    }

    internal async Task RenewAsync(uint lifetimeMs, CancellationToken token)
    {
        if (closed || waiting is not { } candidate || current is not { } previous || lifetimeMs is 0 or > 60000)
            throw Refused();
        await CommunityWorkerFrames.WriteAsync(Input, new { operation = "renew", leaseId = stage.LeaseId, lifetimeMs }, token)
            .ConfigureAwait(false);
        var peer = await CommunityWorkerFrames.ReadAsync<CommunityWorkerPeer>(Output, token).ConfigureAwait(false);
        ValidatePeer(candidate, peer, previous);
        current = peer;
    }

    internal async Task StopAsync(CancellationToken token)
    {
        if (closed) throw Refused();
        await CommunityWorkerFrames.WriteAsync(Input, new { operation = "stop" }, token).ConfigureAwait(false);
        if ((await CommunityWorkerFrames.ReadAsync<CommunityWorkerState>(Output, token).ConfigureAwait(false)).State != "stopped")
            throw Refused();
        await worker.WaitForExitAsync(token).ConfigureAwait(false);
        if (worker.ExitCode != 0) throw Refused();
        closed = true;
    }

    internal static void ValidateCandidate(CommunityWorkerStage stage, CommunityWorkerCandidate candidate)
    {
        if (candidate.State != "candidate" || candidate.Challenge is not { Length: 32 } ||
            !candidate.Challenge.All(Uri.IsHexDigit) || candidate.AssignedIp != stage.AssignedIp ||
            candidate.ProcessId == 0 || candidate.ProcessCreationFiletime == 0 ||
            !HashesMatch(candidate.PeerCertificateSha256, stage.PeerCertificateSha256))
            throw Refused();
    }

    internal static void ValidatePeer(CommunityWorkerCandidate candidate, CommunityWorkerPeer peer, CommunityWorkerPeer? previous)
    {
        if (peer.State != "peer" || peer.ProcessId == 0 || peer.ProcessCreationFiletime == 0 ||
            peer.ClientId != candidate.ClientId || peer.KeyId != candidate.KeyId ||
            peer.ProcessId != candidate.ProcessId || peer.ProcessCreationFiletime != candidate.ProcessCreationFiletime ||
            peer.AssignedIp != candidate.AssignedIp ||
            !HashesMatch(peer.PeerCertificateSha256, candidate.PeerCertificateSha256) ||
            previous is not null &&
                (previous.ProcessId != peer.ProcessId || previous.ProcessCreationFiletime != peer.ProcessCreationFiletime ||
                 previous.ReceivedBytes > peer.ReceivedBytes || previous.SentBytes > peer.SentBytes))
            throw Refused();
    }

    private static bool HashesMatch(string left, string right) =>
        ManagedNativeContract.Hash(left) && ManagedNativeContract.Hash(right) &&
        CryptographicOperations.FixedTimeEquals(Convert.FromHexString(left), Convert.FromHexString(right));

    private static UnauthorizedAccessException Refused() => new("Reçu du contrôleur Community refusé.");

    public async ValueTask DisposeAsync()
    {
        closed = true;
        try
        {
            if (!worker.HasExited)
            {
                // EOF first; Rust tears down its OpenVPN Job independently.
                worker.StandardInput.Close();
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                try { await worker.WaitForExitAsync(limit.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!worker.HasExited)
                {
                    worker.Kill(entireProcessTree: true);
                    await worker.WaitForExitAsync().ConfigureAwait(false);
                }
            }
            await stderr.ConfigureAwait(false);
        }
        finally
        {
            worker.Dispose();
            binaryPin.Dispose();
        }
    }
}
