using System.Security.Cryptography;
using Kermaria.Sstp;

internal static partial class Program
{
    internal static unsafe void EapConfigurationTests()
    {
        byte[] expected = SHA256.HashData("connection data"u8);

        uint Read(byte* buffer, uint* bytes)
        {
            if (buffer == null)
            {
                *bytes = 15;
                return 603;
            }
            "connection data"u8.CopyTo(new Span<byte>(buffer, 15));
            return 0;
        }

        Test("eap-configuration-matches-exact-bytes", () =>
        {
            Check(SstpEapConfiguration.Compare(expected, () => true, Read, default) ==
                SstpEapConfigurationStatus.Matched);
            Check(SstpEapConfiguration.Compare(new byte[32], () => true, Read, default) ==
                SstpEapConfigurationStatus.EapMismatch);
        });
        Test("eap-configuration-phonebook-drift-denied", () =>
        {
            int reads = 0;
            Check(SstpEapConfiguration.Compare(expected, () => ++reads <= 2, Read, default) ==
                SstpEapConfigurationStatus.ProfileRefused);
        });
        Test("eap-configuration-truncated-or-oversize-denied", () =>
        {
            uint Truncated(byte* buffer, uint* bytes)
            {
                if (buffer == null) { *bytes = 15; return 603; }
                *bytes = 14; return 0;
            }
            uint Oversized(byte* buffer, uint* bytes)
            {
                Check(buffer == null);
                *bytes = SstpEapConfiguration.MaximumBytes + 1;
                return 603;
            }
            Check(SstpEapConfiguration.Compare(expected, () => true, Truncated, default) ==
                SstpEapConfigurationStatus.EapUnavailable);
            Check(SstpEapConfiguration.Compare(expected, () => true, Oversized, default) ==
                SstpEapConfigurationStatus.EapUnavailable);
        });
        Test("eap-configuration-native-missing-entry", () =>
        {
            string book = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".pbk");
            Check(SstpEapConfiguration.CompareEntryData(book, "fixture-not-configured", expected,
                () => true, default) == SstpEapConfigurationStatus.EapUnavailable);
        });
        ObserveActiveEapFixtures();
    }

    private static void ObserveActiveEapFixtures()
    {
        var request = new SstpEapObservationRequest
        {
            PhonebookPath = @"C:\fixture\selected.pbk",
            PhonebookSha256 = new string('A', 64),
            EntryName = "fixture",
            EntryId = Guid.NewGuid(),
            Server = "fixture.example.invalid",
            EapConfigurationSha256 = new string('B', 64),
            RasHandle = 33,
            WindowsLogonLuid = 11,
            EapType = 13
        };
        var witness = new RasConnectionWitness(request.RasHandle, request.EntryId, Guid.NewGuid(),
            request.WindowsLogonLuid, request.EntryName, request.PhonebookPath);
        var connected = new DialStatus(0, SstpDialLifecycle.Connected, 0);
        var eap = new DialProjection(0, true, 0, 0x0A000002) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 13 };
        SstpEapObservationResult Read(
            Func<IReadOnlyList<RasConnectionWitness>?> snapshot, Func<nint, DialProjection> projection,
            Func<bool>? stillPinned = null)
            => WindowsSstpEapObservation.ReadStable(request, snapshot, handle =>
            {
                Check(handle == request.RasHandle);
                return connected;
            }, projection, stillPinned ?? (() => true), default);

        Test("eap-witness-same-handle-projection-and-correlation", () =>
        {
            var observed = Read(() => [witness], handle =>
            {
                Check(handle == request.RasHandle);
                return eap;
            });
            Check(observed.Status == SstpEapObservationStatus.Observed && observed.CorrelationId == witness.CorrelationId);
        });
        Test("eap-witness-wrong-method-or-logon-denied", () =>
        {
            Check(Read(() => [witness], _ => eap with { EapTypeId = 25 }).Status ==
                SstpEapObservationStatus.SessionDiverged);
            Check(Read(() => [witness with { LogonLuid = 22 }], _ => eap).Status ==
                SstpEapObservationStatus.WitnessUnavailable);
        });
        Test("eap-witness-session-replaced-between-reads-denied", () =>
        {
            int reads = 0;
            Check(Read(() => ++reads == 1 ? [witness] : [witness with { CorrelationId = Guid.NewGuid() }], _ => eap).Status ==
                SstpEapObservationStatus.SessionDiverged);
            int pin = 0;
            Check(Read(() => [witness], _ => eap, () => ++pin == 1).Status ==
                SstpEapObservationStatus.ProfileOrEapRefused);
        });
    }
}
