using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal sealed record CommunityWorkerPublicFile(string Path, string Sha256);
internal sealed record CommunityWorkerPackage(string Executable, string ImageSha256,
    string OpensslCryptoSha256, string OpensslTlsSha256, string Pkcs11Sha256, string VcRuntimeSha256);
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
    internal const int MaximumFrame = 32 * 1024;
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
            await WriteFrameAsync(channel.Input, request, limit.Token).ConfigureAwait(false);
            if ((await ReadFrameAsync<CommunityWorkerState>(channel.Output, limit.Token).ConfigureAwait(false)).State != "held")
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
        await WriteFrameAsync(Input, new { operation = "admit" }, token).ConfigureAwait(false);
        var candidate = await ReadFrameAsync<CommunityWorkerCandidate>(Output, token).ConfigureAwait(false);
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
        await WriteFrameAsync(Input, new
        {
            operation = "bootstrap", challenge = candidate.Challenge, leaseId = stage.LeaseId,
            interfaceGuid = observedInterfaceId.ToString("D"), interfaceLuid = observedLuid
        }, token).ConfigureAwait(false);
        var peer = await ReadFrameAsync<CommunityWorkerPeer>(Output, token).ConfigureAwait(false);
        ValidatePeer(candidate, peer, null);
        current = peer;
        return peer;
    }

    internal async Task<CommunityWorkerPeer> ObserveAsync(CancellationToken token)
    {
        if (closed || waiting is not { } candidate || current is not { } previous) throw Refused();
        await WriteFrameAsync(Input, new { operation = "observe" }, token).ConfigureAwait(false);
        var peer = await ReadFrameAsync<CommunityWorkerPeer>(Output, token).ConfigureAwait(false);
        ValidatePeer(candidate, peer, previous);
        current = peer;
        return peer;
    }

    internal async Task StopAsync(CancellationToken token)
    {
        if (closed) throw Refused();
        await WriteFrameAsync(Input, new { operation = "stop" }, token).ConfigureAwait(false);
        if ((await ReadFrameAsync<CommunityWorkerState>(Output, token).ConfigureAwait(false)).State != "stopped")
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

    internal static async Task<T> ReadFrameAsync<T>(Stream stream, CancellationToken token)
    {
        var length = new byte[4];
        await stream.ReadExactlyAsync(length, token).ConfigureAwait(false);
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(length);
        if (count is 0 or > MaximumFrame) throw Refused();
        var payload = new byte[(int)count];
        await stream.ReadExactlyAsync(payload, token).ConfigureAwait(false);
        return ManagedNativeContract.Read<T>(payload);
    }

    private static async Task WriteFrameAsync<T>(Stream stream, T value, CancellationToken token)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(value, ManagedNativeContract.Json);
        if (payload.Length is 0 or > MaximumFrame) throw Refused();
        byte[] length = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(length, (uint)payload.Length);
        await stream.WriteAsync(length, token).ConfigureAwait(false);
        await stream.WriteAsync(payload, token).ConfigureAwait(false);
        await stream.FlushAsync(token).ConfigureAwait(false);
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
