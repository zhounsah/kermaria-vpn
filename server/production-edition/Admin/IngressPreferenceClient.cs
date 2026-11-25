using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Kermaria.Server.Admin;

internal sealed record IngressPreference(string Scope, IReadOnlyList<string> AllowedBackendIds, ulong Revision, string? PreferredBackendId);

internal sealed partial class ConfigurationHaClient
{
    private const string PreferenceRoute = "/api/v1/engine-setup/ingress/relay/preference";
    private IngressPreference? ingressPreferenceObservation;

    private void RequirePreferenceSession()
    {
        if (!authenticated || !ingressPreferenceAdministrationEnabled || haAdministrationMode is not ("configuration-history" or "windows-engine"))
            throw new InvalidOperationException("ingress_preference_session_required");
    }

    internal async Task<IngressPreference> ReadIngressPreferenceAsync(CancellationToken ct)
    {
        RequirePreferenceSession();
        ingressPreferenceObservation = null;
        using var doc = await Send(HttpMethod.Get, PreferenceRoute, null, ct);
        try { return ingressPreferenceObservation = ParsePreference(doc.RootElement); }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_ingress_preference_status"); }
    }

    // Observation for the read-only runtime view must not replace the editable review.
    internal async Task<IngressPreference> ReadIngressPreferenceForComparisonAsync(CancellationToken ct)
    {
        RequirePreferenceSession();
        using var doc = await Send(HttpMethod.Get, PreferenceRoute, null, ct);
        try { return ParsePreference(doc.RootElement); }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_ingress_preference_status"); }
    }

    internal async Task<IngressPreference> SaveIngressPreferenceAsync(IngressPreference observed, string target, string reason, CancellationToken ct)
    {
        RequirePreferenceSession();
        if (!ReferenceEquals(observed, ingressPreferenceObservation) || observed.Revision == ulong.MaxValue || !observed.AllowedBackendIds.Contains(target, StringComparer.Ordinal))
            throw new InvalidOperationException("ingress_preference_review_required");
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(c => c <= 0x1f || c is >= '\x7f' and <= '\x9f') || !ValidUnicode(reason))
            throw new ArgumentException("ingress_preference_audit_reason_required");
        ingressPreferenceObservation = null;
        using var doc = await Send(HttpMethod.Put, PreferenceRoute, new { baseRevision = observed.Revision, preferredBackendId = target, key = Guid.NewGuid().ToString("D"), expectedScope = observed.Scope }, ct, reason);
        try
        {
            var result = ParsePreference(doc.RootElement);
            if (result.Scope != observed.Scope || !result.AllowedBackendIds.SequenceEqual(observed.AllowedBackendIds, StringComparer.Ordinal) || result.Revision != observed.Revision + 1 || result.PreferredBackendId != target) throw new FormatException();
            return result;
        }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_ingress_preference_response"); }
    }

    private static IngressPreference ParsePreference(JsonElement x)
    {
        if (x.ValueKind != JsonValueKind.Object || x.EnumerateObject().Count() != 4) throw new FormatException();
        string scope = Sha(x, "scope");
        var array = Prop(x, "allowedBackendIds");
        if (array.ValueKind != JsonValueKind.Array || array.GetArrayLength() is < 1 or > 32) throw new FormatException();
        var ids = new List<string>();
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String) throw new FormatException();
            var id = item.GetString()!;
            if (id.Length is < 1 or > 128 || string.IsNullOrWhiteSpace(id) || id.Any(char.IsControl) || !ValidUnicode(id) || ids.Contains(id, StringComparer.Ordinal)) throw new FormatException();
            ids.Add(id);
        }
        ulong revision = Num(x, "revision");
        var preferred = Prop(x, "preferredBackendId");
        string? value = preferred.ValueKind == JsonValueKind.Null ? null : preferred.ValueKind == JsonValueKind.String ? preferred.GetString() : throw new FormatException();
        if (revision == 0 ? value != null : value == null || !ids.Contains(value, StringComparer.Ordinal)) throw new FormatException();
        return new(scope, ids.AsReadOnly(), revision, value);
    }
}
