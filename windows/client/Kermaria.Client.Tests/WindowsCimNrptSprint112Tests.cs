using System.IO;
using System.Runtime.CompilerServices;
using Kermaria.Agent;

internal static class WindowsCimNrptSprint112Tests
{
    // Keep the existing test runner unchanged; only its network test and full
    // suite run these managed doubles. No CIM adapter is instantiated here.
    [ModuleInitializer]
    internal static void Register()
    {
        var args = Environment.GetCommandLineArgs();
        if (args.Length == 1 || args.Contains("--sprint11-2-network")) Run();
    }

    private sealed class Adapter : INrptCimAdapter
    {
        internal readonly List<(string Class, string Method, IReadOnlyDictionary<string, object?> Args)> Calls = [];
        internal readonly Queue<Func<NrptCimResult>> Results = [];
        public NrptCimResult Invoke(string className, string method, IReadOnlyDictionary<string, object?> arguments)
        {
            Calls.Add((className, method, arguments));
            return Results.Dequeue()();
        }
        internal void Result(uint? code, params IReadOnlyDictionary<string, object?>[] rows) =>
            Results.Enqueue(() => new(code, rows));
        internal void NullOutput(uint? code = 0) => Results.Enqueue(() => new(code, null));
    }

    private static readonly string[] Shared =
    [
        "DirectAccessEnabled", "DirectAccessDnsServers", "DirectAccessQueryIPsecRequired",
        "DirectAccessQueryIPsecEncryption", "DirectAccessProxyType", "DirectAccessProxyName",
        "DnsSecValidationRequired", "DnsSecQueryIPsecRequired", "DnsSecQueryIPsecEncryption", "NameEncoding"
    ];

    private static Dictionary<string, object?> Fields()
    {
        var row = new Dictionary<string, object?>();
        foreach (var key in Shared) row.Add(key, null);
        return row;
    }

    private static Dictionary<string, object?> Local(string id = "{rule-1}", string marker = "marker")
    {
        var row = Fields();
        row["Name"] = id;
        row["Namespace"] = new[] { ".lab.invalid" };
        row["NameServers"] = new[] { "192.0.2.53" };
        row["Comment"] = marker;
        row["IPsecCARestriction"] = null;
        row["Version"] = (uint)1;
        row["DisplayName"] = null;
        row["DnsSecEnabled"] = false;
        return row;
    }

    private static Dictionary<string, object?> Effective()
    {
        var row = Fields();
        row["Namespace"] = ".lab.invalid";
        row["NameServers"] = new[] { "192.0.2.53" };
        row["DnsSecIPsecCARestriction"] = null;
        row["DirectAccessIPsecCARestriction"] = null;
        row["QueryPolicy"] = null;
        row["SecureNameQueryFallback"] = null;
        return row;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception("NRPT CIM : " + message);
    }

    private static void Reject(Action action, string message)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        catch (IOException) { return; }
        catch (InvalidOperationException) { return; }
        throw new Exception("NRPT CIM : refus attendu : " + message);
    }

    internal static void Run()
    {
        var adapter = new Adapter();
        var api = new WindowsCimNrptApi(adapter);

        adapter.NullOutput();
        Reject(() => api.ListEffective(), "politique effective nulle");
        adapter.NullOutput();
        Reject(() => api.ListLocal(), "règles locales nulles");
        adapter.Result(null);
        Reject(() => api.ListLocal(), "code absent");
        adapter.Result(5);
        Reject(() => api.ListLocal(), "code échec");
        adapter.Result(0);
        Check(api.ListLocal().Length == 0, "tableau explicitement vide accepté");
        adapter.Result(0, Effective());
        var effective = api.ListEffective();
        Check(effective.Length == 1 && effective[0].Namespace == ".lab.invalid" &&
            effective[0].Servers.SequenceEqual(new[] { "192.0.2.53" }), "lecture effective");
        Check(adapter.Calls.Last().Args.Count == 1 && (bool)adapter.Calls.Last().Args["Effective"]!, "indicateur effectif");

        var local = Local();
        adapter.Result(0, local);
        var rule = api.ListLocal().Single();
        Check(rule.Id == "{rule-1}" && rule.Policy == effective[0].Policy && rule.Snapshot.Contains("Version"), "instantané local et politique");
        adapter.Result(0, local, local);
        Reject(() => api.ListLocal(), "identifiants dupliqués");
        var partial = Local(); partial.Remove("NameServers");
        adapter.Result(0, partial);
        Reject(() => api.ListLocal(), "instantané partiel");
        var ca = Effective(); ca["DnsSecIPsecCARestriction"] = "CA";
        adapter.Result(0, ca);
        Reject(() => api.ListEffective(), "restriction CA non comparable");
        var queryPolicy = Effective(); queryPolicy["QueryPolicy"] = "QueryIPv6Only";
        adapter.Result(0, queryPolicy);
        Reject(() => api.ListEffective(), "politique de requête non comparable");
        var incompleteEffective = Effective(); incompleteEffective.Remove("QueryPolicy");
        adapter.Result(0, incompleteEffective);
        Reject(() => api.ListEffective(), "instantané effectif incomplet");
        var dnssec = Local(); dnssec["DnsSecEnabled"] = true;
        adapter.Result(0, dnssec);
        Reject(() => api.ListLocal(), "DNSSEC local non comparable");

        var operation = new NetworkOperation(Guid.NewGuid(), "dns", "lab.invalid", "10.0.0.53");
        adapter.NullOutput(null);
        Check(api.ConfirmJournalAbsence([operation], () => true), "CIM nul corroboré par la lecture officielle");
        adapter.NullOutput();
        Check(!api.ConfirmJournalAbsence([operation], () => false), "CIM nul sans corroboration");
        adapter.Result(5);
        Reject(() => api.ConfirmJournalAbsence([operation], () => throw new Exception("repli sur une erreur CIM")),
            "échec CIM explicite conservé");
        adapter.Result(0, Local());
        Check(!api.ConfirmJournalAbsence([operation], () => throw new Exception("règle locale masquée")),
            "règle locale présente");
        adapter.Result(0);
        adapter.Result(0, Effective());
        Check(!api.ConfirmJournalAbsence([operation], () => throw new Exception("règle effective masquée")),
            "règle effective présente");
        adapter.Result(0);
        adapter.Result(0);
        Check(api.ConfirmJournalAbsence([operation], () => throw new Exception("repli après contexte complet")),
            "absence locale et effective explicitement observées");
        const string proof = "KERMARIA_NRPT_BOTH_EMPTY_V1";
        Check(WindowsNrptEmptyInventory.IsEmptyProof(0, 0, proof) &&
            !WindowsNrptEmptyInventory.IsEmptyProof(0, 0, "") &&
            !WindowsNrptEmptyInventory.IsEmptyProof(0, 1, proof) &&
            !WindowsNrptEmptyInventory.IsEmptyProof(3, 0, proof) &&
            !WindowsNrptEmptyInventory.IsEmptyProof(0, 0, proof + "\n"),
            "inventaire officiel strict");

        adapter.Result(0, Local());
        adapter.Result(0, Local());
        var count = adapter.Calls.Count;
        try { api.Create(".lab.invalid", ["192.0.2.53"], "marker"); throw new Exception("création acceptée"); }
        catch (PlatformNotSupportedException) { }
        Check(adapter.Calls.Count == count, "création refusée avant Add sans restitution conditionnelle");
        try { api.DeleteIfUnchanged(rule); throw new Exception("suppression acceptée"); }
        catch (NrptDeleteNotAttemptedException) { }
        Check(adapter.Calls.Count == count, "suppression refusée avant Remove sans précondition atomique");
        Console.WriteLine("NRPT CIM Sprint 11.2 : tests sur doubles OK");
    }
}
