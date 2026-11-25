using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Kermaria.Server.Admin;

internal enum IngressVipOperation { Initialize, Acquire, Release, FinishRelease }
internal sealed record IngressVipState(string ClusterId, ulong Generation, string LocalNode, string PeerNode, int Role, ulong Epoch, string Holder, int Phase, Guid? Transfer);
internal sealed record IngressVipStatus(string Scope, bool PeerListenerRunning, bool JournalInitialized, IngressVipState? State, string? Presence, bool LocalPermit, bool RelayAdmissionPublished, string ServiceAddress, int PrefixLength);
internal sealed record IngressVipResult(IngressVipOperation Operation, Guid OperationId, IngressVipState State);

internal sealed partial class ConfigurationHaClient
{
    private const string VipRoute = "/api/v1/ha/ingress-vip";

    private void RequireVipSession()
    {
        if (!authenticated || haAdministrationMode != "configuration-history" || !ingressVipAdministrationEnabled)
            throw new InvalidOperationException("ingress_vip_session_required");
    }

    internal async Task<IngressVipStatus> ReadIngressVipStatusAsync(CancellationToken ct)
    {
        RequireVipSession();
        using var doc = await Send(HttpMethod.Get, VipRoute, null, ct);
        try { return ParseVipStatus(doc.RootElement); }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_ingress_vip_status"); }
    }

    internal static IReadOnlyList<IngressVipOperation> AvailableIngressVipOperations(IngressVipStatus status)
    {
        try { ValidateVipStatus(status); }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_ingress_vip_status"); }
        var operations = new List<IngressVipOperation>();
        var s = status.State;
        if (!status.PeerListenerRunning) return operations;
        if (s == null) { operations.Add(IngressVipOperation.Initialize); return operations; }
        if (!status.LocalPermit && s.Phase is 1 or 2 or 4 &&
            (status.Presence == "absent" || (status.Presence == "present" && s.Phase == 2 && s.Holder == s.LocalNode)))
            operations.Add(IngressVipOperation.Acquire);
        if (status.LocalPermit) operations.Add(IngressVipOperation.Release);
        if (s.Phase == 3 && s.Transfer is Guid t && t != Guid.Empty) operations.Add(IngressVipOperation.FinishRelease);
        return operations;
    }

    internal async Task<IngressVipResult> ExecuteIngressVipAsync(IngressVipOperation operation, IngressVipStatus observed, string reason, CancellationToken ct)
    {
        RequireVipSession();
        if (!AvailableIngressVipOperations(observed).Contains(operation)) throw new InvalidOperationException("ingress_vip_operation_unavailable");
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(c => c <= 0x1f || c is >= '\x7f' and <= '\x9f') || !ValidUnicode(reason))
            throw new ArgumentException("ingress_vip_audit_reason_required");
        string path = operation switch
        {
            IngressVipOperation.Initialize => "initialize",
            IngressVipOperation.Acquire => "acquire",
            IngressVipOperation.Release => "release",
            IngressVipOperation.FinishRelease => "finish-release/" + observed.State!.Transfer!.Value.ToString("D"),
            _ => throw new InvalidOperationException("ingress_vip_operation_unavailable")
        };
        using var doc = await Send(HttpMethod.Post, VipRoute + "/" + path, null, ct, reason);
        try
        {
            var id = Uuid(doc.RootElement, "operationId");
            if (id == Guid.Empty) throw new FormatException();
            var state = ParseVipState(Prop(doc.RootElement, "state"));
            var prev = observed.State;
            if (state.Phase != (operation == IngressVipOperation.Initialize ? 1 : operation == IngressVipOperation.Acquire ? 2 : 4)) throw new FormatException();
            if (prev != null && (state.ClusterId != prev.ClusterId || state.Generation != prev.Generation || state.LocalNode != prev.LocalNode || state.PeerNode != prev.PeerNode ||
                state.Epoch != checked(prev.Epoch + (operation == IngressVipOperation.Acquire && prev.Holder == prev.LocalNode ? 0UL : 1UL)) ||
                (operation == IngressVipOperation.FinishRelease && state.Transfer != prev.Transfer))) throw new FormatException();
            if (operation == IngressVipOperation.Acquire && prev != null)
            {
                Guid previousTransfer = prev.Transfer ?? Guid.Empty;
                Guid acquiredTransfer = state.Transfer ?? Guid.Empty;
                bool transferMatches = prev.Holder == prev.LocalNode ? acquiredTransfer == previousTransfer :
                    acquiredTransfer != Guid.Empty && acquiredTransfer != previousTransfer;
                if (!transferMatches) throw new FormatException();
            }
            if (operation == IngressVipOperation.Release && state.Transfer == prev?.Transfer) throw new FormatException();
            return new(operation, id, state);
        }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_ingress_vip_response"); }
    }

    private static IngressVipState ParseVipState(JsonElement x)
    {
        var transfer = Prop(x, "transfer");
        var s = new IngressVipState(Id(x, "clusterId"), Num(x, "generation", true), Id(x, "localNode"), Id(x, "peerNode"), checked((int)Num(x, "role")), Num(x, "epoch", true), Id(x, "holder"), checked((int)Num(x, "phase")), transfer.ValueKind == JsonValueKind.Null ? null : Uuid(x, "transfer"));
        ValidateVipState(s); return s;
    }

    private static void ValidateVipState(IngressVipState s)
    {
        if (s == null || !IdValid(s.ClusterId) || !IdValid(s.LocalNode) || !IdValid(s.PeerNode) || string.Equals(s.LocalNode, s.PeerNode, StringComparison.OrdinalIgnoreCase) || s.Generation == 0 || s.Epoch == 0 || s.Role != 2 || (s.Holder != s.LocalNode && s.Holder != s.PeerNode) ||
            !(s.Phase switch { 1 => s.Epoch == 1 && (s.Transfer == null || s.Transfer == Guid.Empty), 2 => s.Holder == s.LocalNode, 3 => s.Holder == s.LocalNode && s.Transfer != null && s.Transfer != Guid.Empty, 4 => s.Holder == s.PeerNode && s.Transfer != null && s.Transfer != Guid.Empty, _ => false })) throw new FormatException();
    }

    private static IngressVipStatus ParseVipStatus(JsonElement x)
    {
        var state = Prop(x, "state"); var presence = Prop(x, "presence");
        var s = new IngressVipStatus(Str(x, "scope"), Bool(x, "peerListenerRunning"), Bool(x, "journalInitialized"), state.ValueKind == JsonValueKind.Null ? null : ParseVipState(state), presence.ValueKind == JsonValueKind.Null ? null : Str(x, "presence"), Bool(x, "localPermit"), Bool(x, "relayAdmissionPublished"), Str(x, "serviceAddress"), checked((int)Num(x, "prefixLength")));
        ValidateVipStatus(s); return s;
    }

    private static void ValidateVipStatus(IngressVipStatus s)
    {
        if (s == null || s.Scope != "ingress-vip" || s.JournalInitialized != (s.State != null) || s.Presence is not (null or "absent" or "present" or "conflict") || s.PrefixLength is < 0 or > 32 ||
            !IPAddress.TryParse(s.ServiceAddress, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != s.ServiceAddress) throw new FormatException();
        if (s.State != null) ValidateVipState(s.State);
        if (s.LocalPermit && (s.State == null || s.State.Phase != 2 || s.State.Holder != s.State.LocalNode)) throw new FormatException();
    }
}
