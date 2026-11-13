using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Kermaria.Sstp;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.NetworkManagement.Ndis;
using Windows.Win32.Networking.WinSock;

internal static partial class Program
{
    private static PrivateIpv4Prefix Prefix(string text = "10.254.254.0/24")
    { Check(PrivateIpv4Prefix.TryParse(text, out var p)); return p!; }
    private static RouteSnapshotRequest RouteRequest(ulong luid = 42, uint index = 7) => new(luid, index, Prefix());

    private static MIB_IPFORWARD_ROW2 Route(uint network = 0x0afefe00, byte length = 24, ulong luid = 42, uint index = 7,
        uint nextHop = 0, uint metric = 3)
    {
        return new()
        {
            InterfaceLuid = new NET_LUID_LH { Value = luid }, InterfaceIndex = index,
            DestinationPrefix = new() { Prefix = SocketAddress(network), PrefixLength = length },
            NextHop = SocketAddress(nextHop), Metric = metric, ValidLifetime = uint.MaxValue
        };
    }

    private static SOCKADDR_INET SocketAddress(uint address)
    {
        var a = new SOCKADDR_INET();
        a.Ipv4.sin_family = ADDRESS_FAMILY.AF_INET;
        a.Ipv4.sin_addr.S_un.S_un_b.s_b1 = (byte)(address >> 24);
        a.Ipv4.sin_addr.S_un.S_un_b.s_b2 = (byte)(address >> 16);
        a.Ipv4.sin_addr.S_un.S_un_b.s_b3 = (byte)(address >> 8);
        a.Ipv4.sin_addr.S_un.S_un_b.s_b4 = (byte)address;
        return a;
    }

    // Fabricated native-layout buffers. This proves managed bounds/decoding/release paths, not a Windows route.
    private sealed unsafe class FixtureRouteApi(params MIB_IPFORWARD_ROW2[] rows) : IRouteTableApi
    {
        internal uint? Count;
        internal uint Error;
        internal uint ResolveError;
        internal uint ResolvedIndex = 7;
        internal uint? SecondIndex;
        internal bool Null;
        internal bool ThrowOnGet;
        internal Action? AfterGet;
        internal int Gets, Frees, Resolves;
        public uint Get(out MIB_IPFORWARD_TABLE2* table)
        {
            Gets++;
            table = null;
            if (!Null)
            {
                table = (MIB_IPFORWARD_TABLE2*)NativeMemory.AllocZeroed((nuint)MIB_IPFORWARD_TABLE2.SizeOf(rows.Length));
                table->NumEntries = Count ?? (uint)rows.Length;
                rows.AsSpan().CopyTo(table->Table.AsSpan(rows.Length));
            }
            AfterGet?.Invoke();
            if (ThrowOnGet) throw new DllNotFoundException();
            return Error;
        }
        public void Free(MIB_IPFORWARD_TABLE2* table) { Frees++; NativeMemory.Free(table); }
        public uint ResolveIndex(ulong luid, out uint index)
        { Resolves++; index = Resolves > 1 ? SecondIndex ?? ResolvedIndex : ResolvedIndex; return ResolveError; }
    }

    private static RouteSnapshotResult ObserveFixture(FixtureRouteApi api) => new WindowsRouteSnapshotObserver(api).Observe(RouteRequest());
    private static void Unknown(RouteSnapshotResult result, RouteObservationReason reason)
    {
        Check(result.State == RouteObservationState.Unknown && result.Reason == reason &&
            result.Connection == SstpConnectionState.Unknown && !result.LaunchEnabled && result.SnapshotEntryCount is null);
    }

    private static unsafe void RouteFixtures()
    {
        Test("route-fixture-private-canonical-boundaries", () =>
        {
            foreach (string text in new[] { "10.0.0.0/8", "10.255.255.255/32", "172.16.0.0/12", "172.31.255.255/32", "192.168.0.0/16", "192.168.255.255/32" })
                Check(PrivateIpv4Prefix.TryParse(text, out _));
            foreach (string? text in new[] { null, "", "0.0.0.0/0", "8.8.8.0/24", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
                "10.0.0.0/7", "172.16.0.0/11", "172.32.0.0/12", "192.168.0.0/15", "10.1.2.3/24", "10.00.0.0/8", "10.0.0.0/08",
                " 10.0.0.0/8", "10.0.0.0/8\n", "10.0.0.0/+8", "0xa.0.0.0/8", "10.0.0/8", "::ffff:10.0.0.0/104", "10.0.0.0/33",
                "10.0.0.0/256", "10.0.0.0/8/8", "10.0.0.0/8\0" }) Check(!PrivateIpv4Prefix.TryParse(text, out _));
        });
        Test("route-fixture-request-bounds-copy-redaction", () =>
        {
            var prefixes = new[] { Prefix() };
            var request = new RouteSnapshotRequest(42, 7, prefixes); prefixes[0] = null!;
            Check(WindowsRouteSnapshotObserver.ValidRequest(request));
            Check(!WindowsRouteSnapshotObserver.ValidRequest(null));
            Check(!WindowsRouteSnapshotObserver.ValidRequest(RouteRequest(luid: 0)));
            Check(!WindowsRouteSnapshotObserver.ValidRequest(RouteRequest(index: 0)));
            foreach (var invalid in new[] { new RouteSnapshotRequest(42, 7), new RouteSnapshotRequest(42, 7, null!),
                new RouteSnapshotRequest(42, 7, new PrivateIpv4Prefix[65]), new RouteSnapshotRequest(42, 7, new PrivateIpv4Prefix[1]),
                new RouteSnapshotRequest(42, 7, Prefix(), Prefix()), new RouteSnapshotRequest(42, 7, Prefix("10.0.0.0/8"), Prefix()) })
            {
                var api = new FixtureRouteApi();
                Unknown(new WindowsRouteSnapshotObserver(api).Observe(invalid), RouteObservationReason.InvalidRequest);
                Check(api.Gets == 0 && api.Resolves == 0);
            }
            Check(!request.ToString().Contains("42") && !Prefix().ToString().Contains("10."));
        });
        Test("route-fixture-exact-observation-no-authorization", () =>
        {
            var api = new FixtureRouteApi(Route()); var r = ObserveFixture(api);
            Check(r.State == RouteObservationState.ExpectedRoutesObserved && r.Reason == RouteObservationReason.None &&
                r.SnapshotEntryCount == 1 && !r.LaunchEnabled && r.Connection == SstpConnectionState.Unknown);
            Check(api.Gets == 1 && api.Frees == 1 && api.Resolves == 2);
        });
        Test("route-fixture-missing-empty-and-subset", () =>
        {
            Check(ObserveFixture(new()).State == RouteObservationState.ExpectedRoutesMissing);
            var r = new WindowsRouteSnapshotObserver(new FixtureRouteApi(Route())).Observe(
                new(42, 7, Prefix(), Prefix("192.168.254.0/24")));
            Check(r.State == RouteObservationState.ExpectedRoutesMissing && r.Connection == SstpConnectionState.Unknown);
        });
        Test("route-fixture-64-distinct-prefixes-observed", () =>
        {
            // LAB_ONLY fabricated addresses; never used as active route or library defaults.
            var prefixes = Enumerable.Range(0, 64).Select(i => Prefix($"10.254.{i}.0/24")).ToArray();
            var nativeRows = Enumerable.Range(0, 64).Select(i => Route(0x0afe0000 | ((uint)i << 8))).ToArray();
            var api = new FixtureRouteApi(nativeRows);
            var r = new WindowsRouteSnapshotObserver(api).Observe(new(42, 7, prefixes));
            Check(r.State == RouteObservationState.ExpectedRoutesObserved && r.SnapshotEntryCount == 64 && api.Frees == 1);
        });
        Test("route-fixture-default-public-loopback-expired-refused", () =>
        {
            foreach (var row in new[] { Route(0, 0), Route(0x08080800), Route(0x7f000000, 8), Route(0xa9fe0000, 16) })
                Unknown(ObserveFixture(new(row)), RouteObservationReason.RejectedRoute);
            var expired = Route(); expired.ValidLifetime = 0;
            Unknown(ObserveFixture(new(expired)), RouteObservationReason.RejectedRoute);
            var loop = Route(); loop.Loopback = true;
            Unknown(ObserveFixture(new(loop)), RouteObservationReason.RejectedRoute);
        });
        Test("route-fixture-unexpected-private-route-refused", () =>
            Unknown(ObserveFixture(new(Route(0x0a010000, 16))), RouteObservationReason.UnexpectedRoute));
        Test("route-fixture-both-interface-identifiers-required", () =>
        {
            Unknown(ObserveFixture(new(Route(index: 8))), RouteObservationReason.InterfaceMismatch);
            Unknown(ObserveFixture(new(Route(luid: 43))), RouteObservationReason.InterfaceMismatch);
            var api = new FixtureRouteApi(Route()) { ResolvedIndex = 8 };
            Unknown(ObserveFixture(api), RouteObservationReason.InterfaceMismatch); Check(api.Gets == 0);
            api = new(Route()) { SecondIndex = 8 };
            Unknown(ObserveFixture(api), RouteObservationReason.InterfaceMismatch); Check(api.Frees == 1);
        });
        Test("route-fixture-duplicates-nexthops-metrics-refused", () =>
        {
            foreach (var second in new[] { Route(), Route(nextHop: 0x0a010101), Route(metric: 99) })
                Unknown(ObserveFixture(new(Route(), second)), RouteObservationReason.AmbiguousRoutes);
        });
        Test("route-fixture-overlap-other-interface-refused", () =>
        {
            foreach (var row in new[] { Route(luid: 43, index: 8), Route(0x0a000000, 8, 43, 8), Route(0x0afefe01, 32, 43, 8) })
                Unknown(ObserveFixture(new(Route(), row)), RouteObservationReason.AmbiguousRoutes);
        });
        Test("route-fixture-unrelated-routes-never-adopted", () =>
        {
            var api = new FixtureRouteApi(Route(), Route(0, 0, 43, 8), Route(0x08080800, 24, 43, 8));
            Check(ObserveFixture(api).State == RouteObservationState.ExpectedRoutesObserved);
            Check(ObserveFixture(new(Route(luid: 43, index: 8))).State == RouteObservationState.Unknown);
        });
        Test("route-fixture-network-byte-order-and-padded-stride", () =>
        {
            var api = new FixtureRouteApi(Route(), Route(0xc0a8fe00, 24, 43, 8, 0xc0a8fe01, 999));
            var read = NativeRouteTableReader.Read(api);
            Check(read.Rows is { Length: 2 } && read.Rows[0].Network == 0x0afefe00 && read.Rows[1].Network == 0xc0a8fe00 &&
                read.Rows[1].NextHop == 0xc0a8fe01 && read.Rows[1].Metric == 999 && api.Frees == 1);
        });
        Test("route-fixture-table-bounds-before-first-row", () =>
        {
            foreach (uint count in new[] { NativeRouteTableReader.MaximumEntries + 1, uint.MaxValue })
            {
                var api = new FixtureRouteApi() { Count = count }; // No advertised rows allocated: must reject before traversal.
                Unknown(ObserveFixture(api), RouteObservationReason.TableTooLarge); Check(api.Frees == 1);
            }
            var max = new FixtureRouteApi(Enumerable.Repeat(Route(), (int)NativeRouteTableReader.MaximumEntries).ToArray());
            Check(NativeRouteTableReader.Read(max).Rows?.Length == NativeRouteTableReader.MaximumEntries && max.Frees == 1);
        });
        Test("route-fixture-null-and-native-errors-release", () =>
        {
            var nil = new FixtureRouteApi() { Null = true };
            Unknown(ObserveFixture(nil), RouteObservationReason.MalformedTable); Check(nil.Frees == 0);
            var error = new FixtureRouteApi(Route()) { Error = 5 };
            var r = ObserveFixture(error); Unknown(r, RouteObservationReason.NativeUnavailable);
            Check(r.NativeError == 5 && error.Frees == 1 && error.Resolves == 1);
            var resolver = new FixtureRouteApi() { ResolveError = 87 };
            Unknown(ObserveFixture(resolver), RouteObservationReason.NativeUnavailable); Check(resolver.Gets == 0);
        });
        Test("route-fixture-malformed-families-prefixes-identifiers", () =>
        {
            for (int i = 0; i < 8; i++)
            {
                var row = Route();
                switch (i)
                {
                    case 0: row.DestinationPrefix.Prefix.si_family = ADDRESS_FAMILY.AF_INET6; break;
                    case 1: row.NextHop.si_family = ADDRESS_FAMILY.AF_UNSPEC; break;
                    case 2: row.DestinationPrefix.PrefixLength = 33; break;
                    case 3: row.DestinationPrefix.Prefix = SocketAddress(0x0afefe01); break;
                    case 4: row.InterfaceLuid.Value = 0; break;
                    case 5: row.InterfaceIndex = 0; break;
                    case 6: row.NextHop.Ipv4.sin_port = 1; break;
                    case 7: row.DestinationPrefix.Prefix.Ipv4.sin_port = 1; break;
                }
                var api = new FixtureRouteApi(row);
                Unknown(ObserveFixture(api), RouteObservationReason.MalformedTable); Check(api.Frees == 1);
            }
        });
        Test("route-fixture-cancel-before-native-and-after-allocation", () =>
        {
            var api = new FixtureRouteApi(Route());
            Unknown(new WindowsRouteSnapshotObserver(api).Observe(RouteRequest(), new(true)), RouteObservationReason.Cancelled);
            Check(api.Gets == 0 && api.Resolves == 0);
            using var cts = new CancellationTokenSource(); api.AfterGet = cts.Cancel;
            Unknown(new WindowsRouteSnapshotObserver(api).Observe(RouteRequest(), cts.Token), RouteObservationReason.Cancelled);
            Check(api.Gets == 1 && api.Frees == 1);
        });
        Test("route-fixture-exception-after-allocation-released", () =>
        {
            var api = new FixtureRouteApi(Route()) { ThrowOnGet = true };
            Unknown(ObserveFixture(api), RouteObservationReason.NativeUnavailable); Check(api.Frees == 1);
        });
        Test("route-fixture-assembly-import-allowlist-system32", () =>
        {
            var imports = typeof(PInvoke).GetMethods(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)
                .Select(m => m.GetCustomAttributes(typeof(DllImportAttribute), false).Cast<DllImportAttribute>().SingleOrDefault())
                .Where(a => a is not null).Cast<DllImportAttribute>().ToArray();
            var allowed = new HashSet<string> { "GetIpForwardTable2", "FreeMibTable", "ConvertInterfaceLuidToIndex",
                "RasGetEntryPropertiesW", "RasGetConnectStatusW", "RasGetProjectionInfoEx", "RasDialW", "RasHangUpW",
                "CloseHandle" }; // CsWin32 generated dependency for Windows handle types; never RAS cleanup.
            Check(imports.Length == allowed.Count && imports.All(i => allowed.Contains(i.EntryPoint!)));
            var methods = typeof(PInvoke).GetMethods(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)
                .Where(m => m.GetCustomAttributes(typeof(DllImportAttribute), false).Length != 0);
            Check(methods.All(m => m.GetCustomAttributes(typeof(DefaultDllImportSearchPathsAttribute), false)
                .Cast<DefaultDllImportSearchPathsAttribute>().Single().Paths == DllImportSearchPath.System32));
        });
    }

    private sealed unsafe class TrackingRouteApi : IRouteTableApi
    {
        private readonly WindowsRouteTableApi native = new();
        internal int Gets, Frees;
        public uint Get(out MIB_IPFORWARD_TABLE2* table) { Gets++; return native.Get(out table); }
        public void Free(MIB_IPFORWARD_TABLE2* table) { Frees++; native.Free(table); }
        public uint ResolveIndex(ulong luid, out uint index) => native.ResolveIndex(luid, out index);
    }

    private static void RouteNative()
    {
        Check(OperatingSystem.IsWindows() && Environment.Is64BitProcess);
        var api = new TrackingRouteApi();
        RouteRow[] rows = [];
        Test("route-native-real-os-table-read-and-free", () =>
        {
            var read = NativeRouteTableReader.Read(api);
            Check(read.Reason == RouteObservationReason.None && read.Rows is { Length: > 0 });
            rows = read.Rows!;
            Check(api.Gets == 1 && api.Frees == 1);
            Console.WriteLine($"NATIVE ipv4_entries={rows.Length}; row_bytes={Marshal.SizeOf<MIB_IPFORWARD_ROW2>()}; table_offset={Marshal.OffsetOf<MIB_IPFORWARD_TABLE2>("Table")}; get_calls={api.Gets}; free_calls={api.Frees}");
        });
        Test("route-native-loopback-agrees-with-dotnet-interface", () =>
        {
            var loop = rows.Single(r => r.Network == 0x7f000000 && r.Length == 8);
            var indices = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                .Select(n => (uint)n.GetIPProperties().GetIPv4Properties().Index).ToArray();
            Check(indices.Contains(loop.InterfaceIndex) && loop.NextHop == 0);
            Check(rows.Any(r => r.InterfaceLuid == loop.InterfaceLuid && r.InterfaceIndex == loop.InterfaceIndex &&
                r.Network == 0x7f000001 && r.Length == 32));
            Check(api.ResolveIndex(loop.InterfaceLuid, out uint index) == 0 && index == loop.InterfaceIndex);
            Console.WriteLine("NATIVE loopback_prefix_host_and_index_correlated=true");
        });
        Test("route-native-real-interface-index-mismatch-refused", () =>
        {
            var row = rows[0]; uint wrong = row.InterfaceIndex == uint.MaxValue ? 1 : row.InterfaceIndex + 1;
            var tracked = new TrackingRouteApi();
            var r = new WindowsRouteSnapshotObserver(tracked).Observe(RouteRequest(row.InterfaceLuid, wrong));
            Unknown(r, RouteObservationReason.InterfaceMismatch); Check(tracked.Gets == 0);
        });
        Test("route-native-invalid-luid-error-is-unknown", () =>
        {
            var r = new WindowsRouteSnapshotObserver().Observe(RouteRequest(ulong.MaxValue, 1));
            Unknown(r, RouteObservationReason.NativeUnavailable); Check(r.NativeError is > 0);
            Console.WriteLine($"NATIVE invalid_luid_error={r.NativeError}");
        });
        Test("route-native-real-default-interface-refused", () =>
        {
            // No fabricated OS result: this host must actually have a default for this qualification case.
            var row = rows.First(r => r.Network == 0 && r.Length == 0);
            // This is a subset of the REAL OS snapshot, not a fixture or a changed route.
            Unknown(WindowsRouteSnapshotObserver.Evaluate(RouteRequest(row.InterfaceLuid, row.InterfaceIndex), [row]),
                RouteObservationReason.RejectedRoute);
            var tracked = new TrackingRouteApi();
            var r = new WindowsRouteSnapshotObserver(tracked).Observe(RouteRequest(row.InterfaceLuid, row.InterfaceIndex));
            Check(r.State == RouteObservationState.Unknown && r.Reason is RouteObservationReason.RejectedRoute or
                RouteObservationReason.UnexpectedRoute or RouteObservationReason.AmbiguousRoutes);
            Check(!r.LaunchEnabled && r.Connection == SstpConnectionState.Unknown && tracked.Gets == 1 && tracked.Frees == 1);
            Console.WriteLine($"NATIVE os_default_row_refusal=RejectedRoute; default_interface_refusal={r.Reason}; get_calls={tracked.Gets}; free_calls={tracked.Frees}");
        });
        Test("route-native-real-loopback-interface-refused", () =>
        {
            var row = rows.First(r => r.Network == 0x7f000000 && r.Length == 8);
            var tracked = new TrackingRouteApi();
            var r = new WindowsRouteSnapshotObserver(tracked).Observe(RouteRequest(row.InterfaceLuid, row.InterfaceIndex));
            Check(r.State == RouteObservationState.Unknown && r.Reason is RouteObservationReason.RejectedRoute or RouteObservationReason.AmbiguousRoutes);
            Check(tracked.Gets == 1 && tracked.Frees == 1 && !r.LaunchEnabled && r.Connection == SstpConnectionState.Unknown);
            Console.WriteLine($"NATIVE loopback_interface_refusal={r.Reason}");
        });
        Test("route-native-cancel-and-invalid-request-before-os", () =>
        {
            var tracked = new TrackingRouteApi(); var observer = new WindowsRouteSnapshotObserver(tracked);
            Unknown(observer.Observe(RouteRequest(), new(true)), RouteObservationReason.Cancelled);
            Unknown(observer.Observe(RouteRequest(luid: 0)), RouteObservationReason.InvalidRequest);
            Check(tracked.Gets == 0 && tracked.Frees == 0);
        });
        Test("route-native-repeat-snapshot-has-balanced-lifetime", () =>
        {
            var read = NativeRouteTableReader.Read(api);
            Check(read.Rows is { Length: > 0 } && api.Gets == 2 && api.Frees == 2);
            // A second successful snapshot is not an assertion that external routes stayed unchanged.
            Console.WriteLine($"NATIVE repeated_ipv4_entries={read.Rows!.Length}; get_calls={api.Gets}; free_calls={api.Frees}");
        });
    }
}
