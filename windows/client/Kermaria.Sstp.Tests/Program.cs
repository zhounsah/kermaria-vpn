using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Kermaria.Sstp;
using Windows.Win32;
using Windows.Win32.NetworkManagement.Rras;
using Windows.Win32.Storage.FileSystem;

internal static partial class Program
{
    private static int passed;
    private static readonly Guid FixtureId = new("36b745ae-22a9-43b2-a51e-266765833cd4");

    private static int Main(string[] args)
    {
        if (args.Length != 1 || args[0] is not ("--fixtures" or "--native" or "--route-fixtures" or "--route-native" or "--dial-fixtures" or "--dial-native" or "--eap-config"))
        { Console.Error.WriteLine("Usage : --fixtures | --native | --route-fixtures | --route-native | --dial-fixtures | --dial-native | --eap-config (aucun paramètre secret)"); return 2; }
        try
        {
            switch (args[0])
            {
                case "--fixtures": Fixtures(); break;
                case "--native": Native(); break;
                case "--route-fixtures": RouteFixtures(); break;
                case "--route-native": RouteNative(); break;
                case "--dial-fixtures": DialFixtures(); break;
                case "--dial-native": DialNative(); break;
                case "--eap-config": EapConfigurationTests(); break;
            }
            Console.WriteLine($"PASS {args[0]} : {passed} tests ; aucune connexion VPN lancée.");
            return 0;
        }
        catch (Exception e)
        {
            // Even failed tests do not dump native structures, paths, exception messages or caller data.
            Console.Error.WriteLine($"FAIL : {e.GetType().Name} ; tests terminés={passed}");
            return 1;
        }
    }

    private static void Test(string name, Action action)
    {
        Console.WriteLine($"TEST {name}");
        action(); passed++;
    }

    private static void Check(bool condition) { if (!condition) throw new InvalidOperationException(); }

    private static SstpInspectionRequest Request(string scope = "LAB_ONLY", string? path = null,
        string name = "LAB_ONLY-fixture", string host = "sstp.dev.invalid", string? hash = null,
        Guid? id = null, string approval = "DEV-fixture-only") => new()
    {
        Scope = scope, ApprovalReference = approval, PhonebookPath = path ?? @"C:\LAB_ONLY\fixture.pbk",
        PhonebookSha256 = hash ?? new string('A', 64), EntryName = name, EntryId = id ?? FixtureId,
        ApprovedDevHost = host
    };

    private static RASENTRYW Entry()
    {
        var e = new RASENTRYW
        {
            dwSize = (uint)Marshal.SizeOf<RASENTRYW>(), guidId = FixtureId,
            dwType = PInvoke.RASET_Vpn, dwVpnStrategy = PInvoke.VS_SstpOnly,
            dwfOptions = PInvoke.RASEO_RequireEAP, dwSubEntries = 1
        };
        Put(PInvoke.RASDT_Vpn, e.szDeviceType.AsSpan());
        Put("sstp.dev.invalid", e.szLocalPhoneNumber.AsSpan());
        return e;
    }

    private static void Put(string value, Span<char> target) { target.Clear(); value.AsSpan().CopyTo(target); }
    private static bool Matches(RASENTRYW entry, SstpInspectionRequest? request = null) =>
        NativeEntryReader.Decode(entry) is { } decoded && EntryPolicy.Matches(decoded, request ?? Request());

    private static void Fixtures()
    {
        Test("fixture-explicit-request", () => Check(WindowsSstpInspector.ValidRequest(Request())));
        Test("fixture-deny-scope-entry-approval-guid", () =>
        {
            Check(!WindowsSstpInspector.ValidRequest(Request(scope: "PROD")));
            Check(!WindowsSstpInspector.ValidRequest(Request(name: "ordinary-vpn")));
            Check(!WindowsSstpInspector.ValidRequest(Request(name: "LAB_ONLY-fixture\0other")));
            Check(!WindowsSstpInspector.ValidRequest(Request(approval: "")));
            Check(!WindowsSstpInspector.ValidRequest(Request(id: Guid.Empty)));
            Check(!WindowsSstpInspector.ValidRequest(null));
        });
        Test("fixture-deny-implicit-unc-device-ads-traversal", () =>
        {
            foreach (string path in new[] { "", "rasphone.pbk", @"\\host\share\rasphone.pbk", @"\\?\C:\a.pbk",
                @"C:\a.pbk:stream.pbk", @"C:\x\..\a.pbk", @"C:\x.\a.pbk", @"C:\x \a.pbk", @"C:\a.txt" })
                Check(!WindowsSstpInspector.ValidRequest(Request(path: path)));
        });
        Test("fixture-deny-host-override-ambiguity", () =>
        {
            foreach (string host in new[] { "", "localhost", "https://sstp.dev.invalid", "sstp.dev.invalid:443",
                "192.0.2.1", "sstp.dev.invalid.", "other@sstp.dev.invalid", "a..invalid", "a\0.invalid" })
                Check(!WindowsSstpInspector.ValidRequest(Request(host: host)));
            Check(!WindowsSstpInspector.ValidRequest(Request(hash: new string('G', 64))));
        });
        Test("fixture-exact-sstp-configuration", () => Check(Matches(Entry())));
        Test("fixture-deny-all-other-strategies", () =>
        {
            for (uint strategy = 0; strategy < 32; strategy++)
            {
                var e = Entry(); e.dwVpnStrategy = strategy;
                Check(Matches(e) == (strategy == PInvoke.VS_SstpOnly));
            }
            var unknown = Entry(); unknown.dwVpnStrategy = uint.MaxValue; Check(!Matches(unknown));
        });
        Test("fixture-deny-host-guid-type-mismatch", () =>
        {
            var e = Entry(); e.guidId = Guid.NewGuid(); Check(!Matches(e));
            e = Entry(); e.dwType = 0; Check(!Matches(e));
            e = Entry(); Put("modem", e.szDeviceType.AsSpan()); Check(!Matches(e));
            Check(!Matches(Entry(), Request(host: "another.dev.invalid")));
        });
        Test("fixture-deny-alternates-multilink-redial", () =>
        {
            var e = Entry(); e.dwAlternateOffset = 1; Check(!Matches(e));
            e = Entry(); e.dwSubEntries = 2; Check(!Matches(e));
            e = Entry(); e.dwRedialCount = 1; Check(!Matches(e));
        });
        Test("fixture-deny-hooks-prerequisites", () =>
        {
            for (int i = 0; i < 6; i++)
            {
                var e = Entry();
                switch (i)
                {
                    case 0: Put("external", e.szScript.AsSpan()); break;
                    case 1: Put("external", e.szCustomDialDll.AsSpan()); break;
                    case 2: Put("external", e.szAutodialDll.AsSpan()); break;
                    case 3: Put("external", e.szAutodialFunc.AsSpan()); break;
                    case 4: Put("external", e.szPrerequisitePbk.AsSpan()); break;
                    case 5: Put("external", e.szPrerequisiteEntry.AsSpan()); break;
                }
                Check(!Matches(e));
            }
        });
        Test("fixture-deny-default-routes-ambient-identity-custom", () =>
        {
            foreach (uint flag in new[] { PInvoke.RASEO_RemoteDefaultGateway, PInvoke.RASEO_UseLogonCredentials,
                PInvoke.RASEO_Custom, PInvoke.RASEO_CustomScript })
            { var e = Entry(); e.dwfOptions |= flag; Check(!Matches(e)); }
            foreach (uint flag in new[] { PInvoke.RASEO2_ReconnectIfDropped, PInvoke.RASEO2_UsePreSharedKey,
                PInvoke.RASEO2_IPv6RemoteDefaultGateway })
            { var e = Entry(); e.dwfOptions2 |= flag; Check(!Matches(e)); }
            var noEap = Entry(); noEap.dwfOptions = 0; Check(!Matches(noEap));
            var future = Entry(); future.dwfOptions3 = 1; Check(!Matches(future));
        });
        Test("fixture-deny-competing-ppp-authentication", () =>
        {
            foreach (uint flag in new[] { PInvoke.RASEO_RequirePAP, PInvoke.RASEO_RequireSPAP,
                PInvoke.RASEO_RequireCHAP, PInvoke.RASEO_RequireMsCHAP, PInvoke.RASEO_RequireMsCHAP2,
                PInvoke.RASEO_RequireW95MSCHAP, PInvoke.RASEO_RequireEncryptedPw, PInvoke.RASEO_RequireMsEncryptedPw })
            { var e = Entry(); e.dwfOptions |= flag; Check(!Matches(e)); }
        });
        Test("fixture-deny-invalid-utf16", () =>
        {
            var e = Entry(); e.szLocalPhoneNumber.AsSpan().Fill('x'); Check(!Matches(e));
            e = Entry(); e.szLocalPhoneNumber.AsSpan()[0] = '\ud800'; Check(!Matches(e));
            e = Entry(); e.szCustomDialDll.AsSpan()[0] = '\n'; Check(!Matches(e));
        });
        Test("fixture-native-buffer-bounds", () =>
        {
            uint size = (uint)Marshal.SizeOf<RASENTRYW>();
            Check(!NativeEntryReader.ValidSize(0)); Check(!NativeEntryReader.ValidSize(size - 1));
            Check(NativeEntryReader.ValidSize(size)); Check(!NativeEntryReader.ValidSize(65537));
            Check(!NativeEntryReader.ValidSize(uint.MaxValue));
        });
        Test("fixture-cancel-before-io", () =>
        {
            var r = new WindowsSstpInspector().Inspect(Request(), new CancellationToken(true));
            Check(r.Code == InspectionCode.Cancelled && !r.LaunchEnabled && r.Connection == SstpConnectionState.Unknown);
        });
        Test("fixture-all-results-launch-disabled-redacted", () =>
        {
            foreach (InspectionCode code in Enum.GetValues<InspectionCode>())
            {
                var r = new SstpInspectionResult(code);
                Check(!r.LaunchEnabled && r.Connection == SstpConnectionState.Unknown);
            }
            Check(!Request().ToString().Contains("sstp.dev.invalid"));
            Check(!NativeEntryReader.Decode(Entry())!.ToString().Contains("sstp.dev.invalid"));
        });
        Test("fixture-ras-imports-no-credential-or-profile-mutation", () =>
        {
            var entrypoints = typeof(PInvoke).GetMethods(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)
                .Select(m => m.GetCustomAttributes(typeof(DllImportAttribute), false).Cast<DllImportAttribute>().SingleOrDefault())
                .Where(a => a is not null).Select(a => a!.EntryPoint).ToHashSet();
            Check(entrypoints.Contains("RasGetEntryPropertiesW"));
            Check(entrypoints.Contains("RasDialW") && entrypoints.Contains("RasHangUpW"));
            Check(!entrypoints.Any(e => e is not null && (e.Contains("Credentials") ||
                e.Contains("EapUserIdentity") || e.StartsWith("RasSet"))));
        });
        Test("fixture-acl-protected-trusted-only", () =>
        {
            var trusted = new HashSet<string> { "S-1-5-18" };
            var acl = new FileSecurity();
            acl.SetSecurityDescriptorSddlForm("O:SYG:SYD:P(A;;FA;;;SY)");
            Check(PhonebookLease.ProtectedFileAcl(acl, trusted));
            foreach (string sddl in new[] { "O:SYG:SYD:(A;;FA;;;SY)", "O:SYG:SYD:P(A;;FR;;;WD)",
                "O:SYG:SYD:P", "O:BAG:BAD:P(A;;FA;;;SY)", "O:SYG:SYD:NO_ACCESS_CONTROL" })
            { acl = new FileSecurity(); acl.SetSecurityDescriptorSddlForm(sddl); Check(!PhonebookLease.ProtectedFileAcl(acl, trusted)); }
        });
    }

    private static unsafe void Native()
    {
        Check(OperatingSystem.IsWindows() && Environment.Is64BitProcess);
        // Only test-owned paths under this worktree. Never use default/user/system phonebooks.
        string root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../artifacts", Guid.NewGuid().ToString("N")));
        Directory.CreateDirectory(root);
        string pbk = Path.Combine(root, "LAB_ONLY-empty.pbk");
        File.WriteAllText(pbk, "; LAB_ONLY synthetic empty phonebook, read-only RAS API tests\r\n");
        try
        {
            Test("native-ras-default-structure-read-not-profile", () =>
            {
                // The documented empty entry returns OS defaults: it does NOT inspect an existing VPN entry.
                var r = NativeEntryReader.Read(pbk, "");
                Console.WriteLine($"NATIVE defaults_error={r.Error?.ToString() ?? "none"}; entry_bytes={Marshal.SizeOf<RASENTRYW>()}");
                Check(r.Error is null && r.Entry is not null);
                Check(!EntryPolicy.Matches(r.Entry!, Request()));
            });
            Test("native-ras-missing-entry", () =>
            {
                var r = NativeEntryReader.Read(pbk, "LAB_ONLY-absent");
                Console.WriteLine($"NATIVE missing_entry_error={r.Error?.ToString() ?? "none"}");
                Check(r.Entry is null && r.Error == 623); // ERROR_CANNOT_FIND_PHONEBOOK_ENTRY
            });
            Test("native-status-null-handle", () =>
            {
                var status = new RASCONNSTATUSW { dwSize = (uint)sizeof(RASCONNSTATUSW) };
                uint error = PInvoke.RasGetConnectStatus(default, &status);
                Console.WriteLine($"NATIVE null_status_error={error}");
                Check(error == 6); // ERROR_INVALID_HANDLE, never a live session handle.
            });
            Test("native-projection-null-handle", () =>
            {
                var projection = new RAS_PROJECTION_INFO { version = RASAPIVERSION.RASAPIVERSION_601 };
                uint bytes = (uint)sizeof(RAS_PROJECTION_INFO);
                uint error = PInvoke.RasGetProjectionInfoEx(default, &projection, &bytes);
                Console.WriteLine($"NATIVE null_projection_error={error}");
                Check(error == 6);
            });
            Protect(pbk);
            string hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(pbk)));
            Test("native-protected-file-pin-and-share-lock", () =>
            {
                using var lease = PhonebookLease.Open(pbk, hash);
                Check(lease.StillMatches());
                try { using var writer = new FileStream(pbk, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); throw new InvalidOperationException(); }
                catch (IOException) { }
                Check(Path.GetDirectoryName(Path.GetFullPath(pbk + ".moved")) == root);
                try { File.Move(pbk, pbk + ".moved"); throw new InvalidOperationException(); }
                catch (IOException) { }
            });
            Test("native-phonebook-parent-pinned-until-release", () =>
            {
                static bool CanRequestDelete(string path)
                {
                    const uint delete = 0x00010000;
                    using var handle = PInvoke.CreateFile(path, delete, FILE_SHARE_MODE.FILE_SHARE_READ |
                        FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE, null,
                        FILE_CREATION_DISPOSITION.OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS |
                        FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_OPEN_REPARSE_POINT, null!);
                    if (!handle.IsInvalid) return true;
                    Check(Marshal.GetLastPInvokeError() == 32); // ERROR_SHARING_VIOLATION
                    return false;
                }
                Check(CanRequestDelete(root));
                using (var lease = PhonebookLease.Open(pbk, hash))
                    Check(lease.StillMatches() && !CanRequestDelete(root));
                Check(CanRequestDelete(root));
                try { using var denied = PhonebookLease.Open(pbk, new string('0', 64)); }
                catch (SecurityException) { }
                Check(CanRequestDelete(root));
            });
            Test("native-hash-mismatch-denied", () =>
            {
                try { using var lease = PhonebookLease.Open(pbk, new string('0', 64)); throw new InvalidOperationException(); }
                catch (SecurityException) { }
            });
            Test("native-inspector-missing-entry-fails-closed", () =>
            {
                var r = new WindowsSstpInspector().Inspect(Request(path: pbk, hash: hash));
                Check(r.Code == InspectionCode.NativeUnavailable && r.NativeError == 623 && !r.LaunchEnabled);
            });
            Test("native-untrusted-file-acl-denied", () =>
            {
                var acl = new FileInfo(pbk).GetAccessControl();
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-1-0"), FileSystemRights.Read, AccessControlType.Allow));
                new FileInfo(pbk).SetAccessControl(acl);
                var r = new WindowsSstpInspector().Inspect(Request(path: pbk, hash: hash));
                Check(r.Code == InspectionCode.ProvenanceRejected && !r.LaunchEnabled);
            });
        }
        finally
        {
            // Only exact files created by this test; no recursive deletion, computed-path move or infrastructure action.
            File.Delete(pbk); Directory.Delete(root);
        }
    }

    private static void Protect(string path)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var acl = new FileSecurity();
        acl.SetAccessRuleProtection(true, false);
        acl.SetOwner(identity.User!);
        foreach (var sid in new[] { identity.User!, new SecurityIdentifier("S-1-5-18"), new SecurityIdentifier("S-1-5-32-544") })
            acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(acl);
    }
}
