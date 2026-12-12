using System.Diagnostics;
using System.IO;
using System.Management;
using System.Text.Json;

namespace Kermaria.Agent;

// The adapter exposes the provider result without interpreting a null output as
// an empty table. It is injectable so tests never open a Windows CIM session.
internal sealed record NrptCimResult(uint? ReturnValue, IReadOnlyDictionary<string, object?>[]? Output);
internal sealed class NrptReversibleWritesUnavailableException() :
    PlatformNotSupportedException("DNS signé indisponible : restitution conditionnelle NRPT non prise en charge");
internal sealed class NrptCimInventoryMissingException() :
    IOException("Inventaire CIM NRPT absent");

internal interface INrptCimAdapter
{
    NrptCimResult Invoke(string className, string method, IReadOnlyDictionary<string, object?> arguments);
}

// A null CIM result carries no proof. Only this bounded, read-only Windows
// inventory can corroborate an entirely empty local and effective policy.
internal static class WindowsNrptEmptyInventory
{
    private const string EmptyProof = "KERMARIA_NRPT_BOTH_EMPTY_V1";
    private const string Script = """
        $ErrorActionPreference = 'Stop'
        $WarningPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $root = [IO.Path]::Combine($PSHOME, 'Modules', 'DnsClient')
        $manifest = [IO.Path]::Combine($root, 'DnsClient.psd1')
        $files = @([IO.Directory]::GetFiles($root))
        if ($files.Count -eq 0 -or $files.Count -gt 64) { exit 2 }
        $files += [IO.Path]::Combine($PSHOME, 'powershell.exe')
        foreach ($file in $files) {
            $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $file
            if ($signature.Status -ne 'Valid' -or $signature.IsOSBinary -ne $true) { exit 2 }
        }
        Import-Module -Name $manifest -ErrorAction Stop
        $local = @(DnsClient\Get-DnsClientNrptRule -ErrorAction Stop)
        $effective = @(DnsClient\Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
        if ($local.Count -ne 0 -or $effective.Count -ne 0) { exit 3 }
        [Console]::Out.Write('KERMARIA_NRPT_BOTH_EMPTY_V1')
        """;

    internal static bool IsEmptyProof(int exitCode, int errorLength, ReadOnlySpan<char> output) =>
        exitCode == 0 && errorLength == 0 && output.SequenceEqual(EmptyProof);

    internal static async Task<bool> ConfirmAsync(CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess) return false;
        var home = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0");
        var start = new ProcessStartInfo(Path.Combine(home, "powershell.exe"))
        {
            WorkingDirectory = home, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.Environment["PSModulePath"] = Path.Combine(home, "Modules");
        foreach (var argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", Script })
            start.ArgumentList.Add(argument);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        using var process = Process.Start(start) ?? throw new IOException("Inventaire Windows NRPT indisponible");
        char[] output = new char[EmptyProof.Length + 1], stderr = new char[1];
        try
        {
            var readOutput = process.StandardOutput.ReadBlockAsync(output.AsMemory(), deadline.Token);
            var readError = process.StandardError.ReadBlockAsync(stderr.AsMemory(), deadline.Token);
            await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
            int count = await readOutput.ConfigureAwait(false);
            int errorCount = await readError.ConfigureAwait(false);
            return IsEmptyProof(process.ExitCode, errorCount, output.AsSpan(0, count));
        }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested)
        {
            throw new TimeoutException("Inventaire Windows NRPT expiré", error);
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
    }
}

internal sealed class WindowsCimNrptAdapter : INrptCimAdapter
{
    public NrptCimResult Invoke(string className, string method, IReadOnlyDictionary<string, object?> arguments)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var cls = new ManagementClass(@"root\Microsoft\Windows\Dns", className, null);
        using var input = cls.GetMethodParameters(method);
        foreach (var item in arguments) input[item.Key] = item.Value;
        using var result = cls.InvokeMethod(method, input, null);
        if (result is null) return new(null, null);
        object? status = result.Properties["ReturnValue"]?.Value;
        object? raw = result.Properties["cmdletOutput"]?.Value;
        IReadOnlyDictionary<string, object?>[]? rows = raw switch
        {
            ManagementBaseObject one => [ReadObject(one)],
            ManagementBaseObject[] many => many.Select(ReadObject).ToArray(),
            null => null,
            _ => throw new InvalidDataException("Format de sortie CIM NRPT inconnu")
        };
        return new(status is uint n ? n : null, rows);
    }

    private static IReadOnlyDictionary<string, object?> ReadObject(ManagementBaseObject obj)
    {
        var fields = new SortedDictionary<string, object?>(StringComparer.Ordinal);
        foreach (PropertyData property in obj.Properties) fields.Add(property.Name, CopyValue(property.Value));
        return fields;
    }

    private static object? CopyValue(object? value) => value switch
    {
        null or string or bool or byte or sbyte or short or ushort or int or uint or long or ulong or float or double => value,
        string[] array => array.ToArray(),
        bool[] array => array.ToArray(),
        byte[] array => array.ToArray(),
        ushort[] array => array.ToArray(),
        uint[] array => array.ToArray(),
        ulong[] array => array.ToArray(),
        _ => throw new InvalidDataException("Propriété CIM NRPT non représentable")
    };
}

internal sealed class WindowsCimNrptApi(INrptCimAdapter adapter) : INrptApi
{
    internal WindowsCimNrptApi() : this(new WindowsCimNrptAdapter()) { }
    private const string RuleClass = "PS_DnsClientNrptRule";
    private const string PolicyClass = "PS_DnsClientNrptPolicy";
    private static readonly string[] SharedFields =
    [
        "DirectAccessEnabled", "DirectAccessDnsServers", "DirectAccessQueryIPsecRequired",
        "DirectAccessQueryIPsecEncryption", "DirectAccessProxyType", "DirectAccessProxyName",
        "DnsSecValidationRequired", "DnsSecQueryIPsecRequired", "DnsSecQueryIPsecEncryption",
        "NameEncoding"
    ];
    private static readonly string[] LocalFields =
    [
        "Version", "Namespace", "Name", "DisplayName", "DnsSecEnabled",
        "DnsSecValidationRequired", "DnsSecQueryIPsecRequired", "DnsSecQueryIPsecEncryption",
        "DirectAccessEnabled", "IPsecCARestriction", "DirectAccessDnsServers",
        "DirectAccessQueryIPsecRequired", "DirectAccessQueryIPsecEncryption", "DirectAccessProxyType",
        "DirectAccessProxyName", "NameServers", "NameEncoding", "Comment"
    ];
    private static readonly string[] EffectiveFields =
    [
        "Namespace", "DirectAccessEnabled", "QueryPolicy", "SecureNameQueryFallback",
        "DnsSecIPsecCARestriction", "DnsSecValidationRequired", "DnsSecQueryIPsecRequired",
        "DnsSecQueryIPsecEncryption", "DirectAccessIPsecCARestriction", "DirectAccessQueryIPsecRequired",
        "DirectAccessQueryIPsecEncryption", "DirectAccessDnsServers", "DirectAccessProxyType",
        "DirectAccessProxyName", "NameServers", "NameEncoding"
    ];

    private IReadOnlyDictionary<string, object?>[] ReadInventory(string cls, Dictionary<string, object?> args)
    {
        var result = adapter.Invoke(cls, "Get", args) ?? throw new IOException("Résultat CIM NRPT absent");
        if (result.Output is null && result.ReturnValue is null or 0)
            throw new NrptCimInventoryMissingException();
        if (result.ReturnValue is not uint code) throw new IOException("Code CIM NRPT absent");
        if (code != 0) throw new IOException($"Échec CIM NRPT : {code}");
        return result.Output ?? throw new IOException("Sortie CIM NRPT nulle : état inconnu");
    }

    private static object? Field(IReadOnlyDictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out var value) ? value : throw new InvalidDataException($"Propriété NRPT absente : {key}");

    private static string RequiredString(IReadOnlyDictionary<string, object?> row, string key) =>
        Field(row, key) is string s && !string.IsNullOrWhiteSpace(s) ? s :
            throw new InvalidDataException($"Propriété NRPT invalide : {key}");

    private static string[] Strings(IReadOnlyDictionary<string, object?> row, string key, bool required = false)
    {
        var value = Field(row, key);
        var strings = value switch
        {
            string[] arr => arr.ToArray(),
            null when !required => [],
            _ => throw new InvalidDataException($"Tableau NRPT invalide : {key}")
        };
        if ((required && strings.Length == 0) || strings.Any(string.IsNullOrWhiteSpace))
            throw new InvalidDataException($"Tableau NRPT vide ou incomplet : {key}");
        return strings;
    }

    private static string Snapshot(IReadOnlyDictionary<string, object?> fields)
    {
        // JSON includes every returned field, its type and its value, in stable key order.
        var sorted = new SortedDictionary<string, object?>(StringComparer.Ordinal);
        foreach (var pair in fields)
        {
            var v = pair.Value;
            if (v is not (null or string or bool or byte or sbyte or short or ushort or int or uint or long or ulong or float or double or string[] or bool[] or byte[] or ushort[] or uint[] or ulong[]))
                throw new InvalidDataException("Propriété NRPT non représentable");
            sorted.Add(pair.Key, v is null ? null : new object[] { v.GetType().FullName!, v });
        }
        if (sorted.Count == 0) throw new InvalidDataException("Instantané NRPT vide");
        return JsonSerializer.Serialize(sorted);
    }

    private static string Policy(IReadOnlyDictionary<string, object?> row, bool effective)
    {
        var fields = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var key in SharedFields) fields.Add(key, Field(row, key));
        // The local model has one CA restriction and the effective model has two;
        // no equivalence is asserted for non-empty restrictions.
        string[] caKeys = effective
            ? ["DnsSecIPsecCARestriction", "DirectAccessIPsecCARestriction"]
            : ["IPsecCARestriction"];
        foreach (var key in caKeys)
            if (Field(row, key) is not null and not "") throw new InvalidDataException("Restriction CA NRPT non comparable");
        // These settings have no direct counterpart in the other CIM class.
        if (effective)
        {
            foreach (var key in new[] { "QueryPolicy", "SecureNameQueryFallback" })
                if (Field(row, key) is not null and not "") throw new InvalidDataException("Politique NRPT non comparable");
        }
        else if (Field(row, "DnsSecEnabled") is not null and not false)
            throw new InvalidDataException("DNSSEC NRPT non comparable");
        return Snapshot(fields);
    }

    private static NrptRule ReadRule(IReadOnlyDictionary<string, object?> row)
    {
        foreach (var name in LocalFields) _ = Field(row, name);
        var id = RequiredString(row, "Name");
        var marker = Field(row, "Comment") switch
        {
            null => "",
            string text => text,
            _ => throw new InvalidDataException("Commentaire NRPT invalide")
        };
        return new(id, Strings(row, "Namespace", true), Strings(row, "NameServers"), marker, Snapshot(row), Policy(row, false));
    }

    public NrptRule[] ListLocal()
    {
        var rows = ReadInventory(RuleClass, []);
        var rules = rows.Select(ReadRule).ToArray();
        if (rules.Select(x => x.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() != rules.Length)
            throw new InvalidDataException("Identifiant NRPT local dupliqué");
        return rules;
    }

    public NrptEffectiveRule[] ListEffective()
    {
        var rows = ReadInventory(PolicyClass, new() { ["Effective"] = true });
        return rows.Select(row =>
        {
            foreach (var name in EffectiveFields) _ = Field(row, name);
            return new NrptEffectiveRule(RequiredString(row, "Namespace"), Strings(row, "NameServers"), Snapshot(row), Policy(row, true));
        }).ToArray();
    }

    internal bool ConfirmJournalAbsence(NetworkOperation[] operations, Func<bool> corroborateEmpty)
    {
        try { return new WindowsNrptBackend(this).ConfirmAbsent(operations); }
        catch (NrptCimInventoryMissingException) { return corroborateEmpty(); }
    }

    // This provider can read the policy, but cannot undo an Add with the required ownership check.
    internal static void RequireReversibleWrites() => throw new NrptReversibleWritesUnavailableException();

    public NrptRule Create(string nameSpace, string[] servers, string marker) => throw new NrptReversibleWritesUnavailableException();

    public void DeleteIfUnchanged(NrptRule snapshot)
    {
        // CIM Remove(Name) has no atomic snapshot precondition. Even an exact ID
        // can be modified or replaced between a read and the removal.
        throw new NrptDeleteNotAttemptedException("Suppression NRPT refusée : comparaison atomique indisponible");
    }
}
