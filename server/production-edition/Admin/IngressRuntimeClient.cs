using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Kermaria.Server.Admin;

internal sealed record IngressRuntimeBackend(string BackendId, bool Ready, ulong ActiveRelays, ulong? ObservationAgeMs);
internal sealed record IngressRuntimeStatus(string Scope, string ConfigSha256, DateTimeOffset ObservedAtUtc,
    bool ListenerBound, bool SelectionReady, string? PreferredBackendId, ulong? PreferenceRevision,
    IReadOnlyList<IngressRuntimeBackend> Backends);

internal sealed partial class ConfigurationHaClient
{
    internal async Task<IngressRuntimeStatus> ReadIngressRuntimeAsync(CancellationToken ct)
    {
        if (!authenticated || !ingressRuntimeObservationEnabled || haAdministrationMode is not ("configuration-history" or "windows-engine"))
            throw new InvalidOperationException("ingress_runtime_session_required");
        using var doc = await Send(HttpMethod.Get, "/api/v1/engine-setup/ingress/relay/runtime", null, ct);
        try { return ParseIngressRuntime(doc.RootElement); }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_ingress_runtime_status"); }
    }

    internal static bool? CompareIngressRuntimePreference(IngressRuntimeStatus runtime, IngressPreference saved)
    {
        if (runtime.Scope != saved.Scope || !runtime.Backends.Select(b => b.BackendId).SequenceEqual(saved.AllowedBackendIds, StringComparer.Ordinal) ||
            runtime.PreferenceRevision is null or 0 || saved.Revision == 0) return null;
        return runtime.PreferenceRevision == saved.Revision && runtime.PreferredBackendId == saved.PreferredBackendId;
    }

    private static IngressRuntimeStatus ParseIngressRuntime(JsonElement x)
    {
        if (x.ValueKind != JsonValueKind.Object || x.EnumerateObject().Count() != 9 || Str(x, "schema") != "kermaria-ingress-runtime-v1") throw new FormatException();
        var scope = Sha(x, "scope"); var digest = Sha(x, "configSha256");
        string timestamp = Str(x, "observedAtUtc");
        if (!Regex.IsMatch(timestamp, @"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|\+00:00)\z", RegexOptions.CultureInvariant) ||
            !DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.None, out var observed) || observed.Offset != TimeSpan.Zero) throw new FormatException();
        bool bound = Bool(x, "listenerBound"), selection = Bool(x, "selectionReady");
        var preferredElement = Prop(x, "preferredBackendId");
        string? preferred = preferredElement.ValueKind == JsonValueKind.Null ? null : preferredElement.ValueKind == JsonValueKind.String ? preferredElement.GetString() : throw new FormatException();
        ulong? revision = NullableNum(x, "preferenceRevision");
        var array = Prop(x, "backends");
        if (array.ValueKind != JsonValueKind.Array || array.GetArrayLength() is < 1 or > 32) throw new FormatException();
        var backends = new List<IngressRuntimeBackend>(); ulong total = 0;
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object || item.EnumerateObject().Count() != 4) throw new FormatException();
            string id = Str(item, "backendId");
            if (id.Length is < 1 or > 128 || string.IsNullOrWhiteSpace(id) || id.Any(char.IsControl) || !ValidUnicode(id) || backends.Any(b => b.BackendId == id)) throw new FormatException();
            bool ready = Bool(item, "ready"); ulong active = Num(item, "activeRelays"); ulong? age = NullableNum(item, "observationAgeMs");
            if (active > 10000 || ready && age == null) throw new FormatException();
            total = checked(total + active); if (total > 10000) throw new FormatException();
            backends.Add(new(id, ready, active, age));
        }
        if ((preferred != null && !backends.Any(b => b.BackendId == preferred)) || revision == 0 ||
            (preferred == null && revision != null) || (selection && (!bound || preferred == null || !backends.Any(b => b.Ready)))) throw new FormatException();
        return new(scope, digest, observed, bound, selection, preferred, revision, backends.AsReadOnly());
    }
}
