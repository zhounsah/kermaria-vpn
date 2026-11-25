using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

namespace Kermaria.ServerProduction;

internal enum IngressVipPresence { Absent, Present, Conflict }

internal sealed record IngressVipEffect(Func<CancellationToken, Task<IngressVipPresence>> Observe,
    Func<CancellationToken, Task> Assign, Func<CancellationToken, Task> Withdraw);

internal sealed record IngressVipObservation(HaRoleState? State, IngressVipPresence? Presence, bool LocalPermit,
    bool RelayAdmissionPublished = false);

internal sealed class HaIngressVip
{
    private const HaExclusiveRole Role = HaExclusiveRole.IngressVip;
    internal const string BindingName = "ha-v1-ingress-vip.binding";
    private readonly HaRoleAuthority authority;
    private readonly string directory;
    private readonly string binding;
    private readonly string identitySha256;
    private readonly byte[] bindingDigest;
    private readonly IngressVipEffect effect;
    private readonly bool machineOwned;
    private readonly SemaphoreSlim transition = new(1, 1);
    private HaRoleLease? lease;
    private IngressVipAdmission? admission;

    private sealed record VipRequest(HaRoleChallenge Challenge, string VipSha256);
    private sealed record VipEvidence(HaRoleExclusion Exclusion, string VipSha256);
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        MaxDepth = 4
    };

    internal HaIngressVip(HaRoleAuthority authority, string directory, string identitySha256,
        Guid interfaceId, IngressVipEffect effect, bool machineOwned = true)
    {
        if (identitySha256 is not { Length: 64 } || !identitySha256.All(c => char.IsAsciiHexDigitLower(c)) ||
            interfaceId == Guid.Empty) throw new ArgumentException("An exact ingress VIP identity is required.");
        this.authority = authority;
        this.directory = directory;
        this.identitySha256 = identitySha256;
        this.effect = effect;
        this.machineOwned = machineOwned;
        binding = Path.Combine(directory, BindingName);
        bindingDigest = SHA256.HashData(Encoding.UTF8.GetBytes($"kermaria-ingress-vip-binding-v1\0{identitySha256}\0{interfaceId:D}"));
    }

    internal async Task<IngressVipObservation> ObserveAsync(CancellationToken stop)
    {
        await EnterAsync(stop);
        try
        {
            var state = ReadStateUnderGate();
            if (state is null) return new(null, null, false);
            var presence = await effect.Observe(stop);
            bool localPermit = OwnsPermit(state);
            return new(state, presence, localPermit, localPermit && admission is not null && presence == IngressVipPresence.Present);
        }
        finally { transition.Release(); }
    }

    internal async Task<(HaRoleState? State, bool LocalPermit)> ObservePermitAsync(CancellationToken stop)
    {
        await EnterAsync(stop);
        try
        {
            var state = ReadStateUnderGate();
            return (state, state is not null && OwnsPermit(state));
        }
        finally { transition.Release(); }
    }

    private bool OwnsPermit(HaRoleState state) => lease is { IsLive: true } && lease.State == state;

    private HaRoleState? ReadStateUnderGate()
    {
        if (!HaRoleAuthority.JournalExists(directory, Role)) return null;
        VerifyBinding();
        return authority.Read(Role);
    }

    internal async Task<HaRoleState> InitializeAsync(CancellationToken stop)
    {
        await EnterAsync(stop);
        try
        {
            if (HaRoleAuthority.JournalExists(directory, Role))
                throw new InvalidOperationException("Ingress VIP authority is already initialized.");
            if (await effect.Observe(stop) != IngressVipPresence.Absent)
                throw new InvalidOperationException("Ingress VIP must be absent before initialization.");
            stop.ThrowIfCancellationRequested();
            if (!BindingExists(directory)) PublishBinding();
            VerifyBinding();
            authority.Initialize(Role);
            return authority.Read(Role);
        }
        finally { transition.Release(); }
    }

    internal Task<HaRoleState> AcquireAsync(RemoteRoleEvidenceClient peer, Func<bool> listenerCurrent,
        CancellationToken stop, HaRoleState? expectedCurrent = null) =>
        AcquireCoreAsync((_, cancellation) => authority.AcquireAsync(Role, (challenge, proofCancellation) =>
            QueryAsync(peer, challenge, proofCancellation), cancellation, expectedCurrent), listenerCurrent, stop);

    internal Task<HaRoleState> AcquireAfterExternalExclusionAsync(HaRoleState expected, ReadOnlyMemory<byte> signingKey,
        Func<HaExternalExclusionChallenge, CancellationToken, Task<HaExternalExclusionEnvelope?>> request,
        Action<HaExternalExclusionReceipt> auditVerified, Func<bool> listenerCurrent, CancellationToken stop) =>
        AcquireCoreAsync((_, cancellation) => authority.AcquireAfterExternalExclusionAsync(expected, identitySha256,
            signingKey, request, auditVerified, cancellation), listenerCurrent, stop);

    private async Task<HaRoleState> AcquireCoreAsync(Func<HaRoleState, CancellationToken, Task<HaRoleLease>> acquire,
        Func<bool> listenerCurrent, CancellationToken stop)
    {
        await EnterAsync(stop);
        try
        {
            VerifyBinding();
            if (lease is { IsLive: true }) throw new InvalidOperationException("Ingress VIP permit is already held.");
            var previous = authority.Read(Role);
            var presence = await effect.Observe(stop);
            if (presence != IngressVipPresence.Absent && !(presence == IngressVipPresence.Present &&
                previous is { Phase: HaLocalRolePhase.Held } && previous.Holder == previous.LocalNode))
                throw new InvalidOperationException("Local VIP presence does not match the durable authority.");
            var acquired = await acquire(previous, stop);
            bool assigning = false;
            try
            {
                stop.ThrowIfCancellationRequested();
                VerifyBinding();
                if (!listenerCurrent()) throw new InvalidOperationException("Local VIP evidence listener has stopped.");
                assigning = true;
                await effect.Assign(stop);
                if (await effect.Observe(stop) != IngressVipPresence.Present || !listenerCurrent())
                    throw new InvalidOperationException("Ingress VIP assignment is not verified.");
                stop.ThrowIfCancellationRequested();
                var state = acquired.State;
                admission = IngressVipAdmission.Publish(new(directory, state.ClusterId, state.Generation, state.LocalNode, identitySha256), machineOwned);
                lease = acquired;
                return state;
            }
            catch
            {
                try
                {
                    CloseAdmission();
                    if (assigning) await effect.Withdraw(CancellationToken.None);
                }
                finally { acquired.Dispose(); }
                throw;
            }
        }
        finally { transition.Release(); }
    }

    internal async Task<HaRoleState> ReleaseAsync(CancellationToken stop)
    {
        await EnterAsync(stop);
        try
        {
            VerifyBinding();
            var current = lease ?? throw new InvalidOperationException("A live ingress VIP permit is required.");
            stop.ThrowIfCancellationRequested();
            CloseAdmission();
            var pending = current.BeginRelease();
            lease = null;
            return await CompleteAsync(pending.Transfer, stop);
        }
        finally { transition.Release(); }
    }

    internal async Task<HaRoleState> FinishReleaseAsync(Guid transfer, CancellationToken stop)
    {
        await EnterAsync(stop);
        try
        {
            VerifyBinding();
            return await CompleteAsync(transfer, stop);
        }
        finally { transition.Release(); }
    }

    internal async Task StopAsync()
    {
        await transition.WaitAsync();
        try
        {
            var current = lease;
            try
            {
                CloseAdmission();
                if (current is null) return;
                VerifyBinding();
                current.Execute(() => true);
                await effect.Withdraw(CancellationToken.None);
                if (await effect.Observe(CancellationToken.None) != IngressVipPresence.Absent)
                    throw new InvalidOperationException("Ingress VIP shutdown withdrawal is unverified.");
            }
            finally { lease = null; current?.Dispose(); }
        }
        finally { transition.Release(); }
    }

    private void CloseAdmission()
    {
        var active = admission;
        admission = null;
        active?.Dispose();
    }

    private Task<HaRoleState> CompleteAsync(Guid transfer, CancellationToken stop) =>
        authority.CompleteReleaseAsync(Role, transfer, async (state, cancellation) =>
        {
            VerifyBinding();
            if (state.Phase == HaLocalRolePhase.Fencing) await effect.Withdraw(cancellation);
            return await effect.Observe(cancellation) == IngressVipPresence.Absent;
        }, stop);

    internal Func<byte[], CancellationToken, Task<byte[]?>> WithConfigurationPublisher(
        Func<byte[], CancellationToken, Task<byte[]?>> configuration) => async (frame, stop) =>
    {
        bool vipRequest;
        try
        {
            using var document = JsonDocument.Parse(frame, new JsonDocumentOptions { MaxDepth = 4 });
            vipRequest = document.RootElement.ValueKind == JsonValueKind.Object && document.RootElement.TryGetProperty("vipSha256", out _);
        }
        catch (JsonException) { return null; }
        return vipRequest ? await PublishProofAsync(frame, stop) : await configuration(frame, stop);
    };

    internal async Task<byte[]?> PublishProofAsync(byte[] frame, CancellationToken stop)
    {
        try
        {
            var request = JsonSerializer.Deserialize<VipRequest>(frame, Wire);
            if (request?.Challenge is not { Role: Role } challenge || request.VipSha256 != identitySha256) return null;
            VerifyBinding();
            var proof = await authority.ProveExclusionAsync(challenge, async cancellation =>
            {
                VerifyBinding();
                return await effect.Observe(cancellation) == IngressVipPresence.Absent;
            }, stop);
            return JsonSerializer.SerializeToUtf8Bytes(new VipEvidence(proof, identitySha256), Wire);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException or
            InvalidDataException or JsonException or ArgumentException or System.ComponentModel.Win32Exception) { return null; }
    }

    private async Task<HaRoleExclusion?> QueryAsync(RemoteRoleEvidenceClient peer, HaRoleChallenge challenge, CancellationToken stop)
    {
        try
        {
            byte[]? response = await peer.QueryAsync(JsonSerializer.SerializeToUtf8Bytes(new VipRequest(challenge, identitySha256), Wire), stop);
            var evidence = response is null ? null : JsonSerializer.Deserialize<VipEvidence>(response, Wire);
            return evidence?.VipSha256 == identitySha256 ? evidence.Exclusion : null;
        }
        catch (Exception error) when (error is IOException or SocketException or AuthenticationException or InvalidDataException or JsonException)
        { return null; }
    }

    private async Task EnterAsync(CancellationToken stop)
    {
        if (!await transition.WaitAsync(0, stop)) throw new InvalidOperationException("Ingress VIP authority is busy.");
    }

    internal static bool BindingExists(string directory)
    {
        try { _ = File.GetAttributes(Path.Combine(directory, BindingName)); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private void VerifyBinding()
    {
        StorageSecurity.Verify(binding, true);
        if (machineOwned && OperatingSystem.IsWindows())
        {
            var acl = new FileInfo(binding).GetAccessControl();
            if (!acl.AreAccessRulesProtected || acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
                !owner.IsWellKnown(WellKnownSidType.LocalSystemSid) && !owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                throw new InvalidDataException("Ingress VIP binding requires protected machine ownership.");
        }
        using var input = new FileStream(binding, FileMode.Open, FileAccess.Read, FileShare.Read);
        Span<byte> digest = stackalloc byte[32];
        input.ReadExactly(digest);
        if (input.ReadByte() != -1 || !CryptographicOperations.FixedTimeEquals(digest, bindingDigest))
            throw new InvalidDataException("The enrolled ingress VIP binding differs from configuration.");
    }

    private void PublishBinding()
    {
        string pending = binding + "." + Guid.NewGuid().ToString("N") + ".pending";
        bool created = false;
        try
        {
            using (var file = DirectoryAuthenticationStore.PrivateFile(pending))
            {
                created = true;
                file.Write(bindingDigest);
                file.Flush(true);
            }
            StorageSecurity.Verify(pending, true);
            File.Move(pending, binding, overwrite: false);
            created = false;
        }
        finally
        {
            if (created) File.Delete(pending);
        }
    }
}
