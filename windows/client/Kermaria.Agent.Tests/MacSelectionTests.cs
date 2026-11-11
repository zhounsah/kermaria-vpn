
using System.Net;
using System.Text;
using Kermaria.Agent;
using Kermaria.ManagedAdapters;
using Kermaria.NetworkAccess;

internal static class MacSelectionTests
{
    internal static void Run()
    {
        int passed = 0;
        void Check(bool condition) { if (!condition) throw new Exception("MAC selection failed"); passed++; }
        void Reject(Action action)
        {
            try { action(); }
            catch (Exception error) when (error is InvalidDataException or ArgumentException) { passed++; return; }
            throw new Exception("Invalid MAC was accepted");
        }
        byte[] instance = new byte[16]; instance[0] = 1;
        string[] accepted = ["00FF4BE5D8FC", "021122334455", "AC123456789A"];
        foreach (string selected in accepted)
        {
            byte[] mac = Convert.FromHexString(selected);
            Check(NetworkGrantVerifier.Mac(selected).AsSpan().SequenceEqual(mac));
            var profile = new AuthorizedSessionProfileLab(1, instance, mac, "org-lab", "hub-lab");
            Check(profile.Mac.SequenceEqual(mac));
            _ = new IpOverEthernetAdapter(mac, Convert.FromHexString("02AABBCCDDEE"),
                IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.11"));
            passed++;
            new TapWindows6Binding(Guid.NewGuid(), @"ROOT\NET\0001", selected).Validate();
            passed++;
        }
        foreach (string rejected in new[] { "000000000000", "010000000001", "030000000001", "FFFFFFFFFFFF" })
        {
            Reject(() => NetworkGrantVerifier.Mac(rejected));
            Reject(() => new AuthorizedSessionProfileLab(1, instance, Convert.FromHexString(rejected), "org-lab", "hub-lab"));
        }

        var scope = new MachineScope("org-lab", "poste-lab", Guid.NewGuid());
        var adapter = new ManagedAdapter(Guid.NewGuid(), 1, "L2", AdapterKind.L2, accepted[0]);
        var rights = new ManagedPermissions(true, false, false, false, false);
        var initial = new DesiredConfiguration(1, scope, 1, [adapter], [], null, rights, null);
        ManagedValidation.Validate(initial, scope); passed++;
        byte[] document = ManagedJson.WriteConfiguration(initial, scope);
        Check(Encoding.UTF8.GetString(document).Contains("\"mac_hex\":\"00FF4BE5D8FC\""));
        Check(ManagedJson.ReadConfiguration(document, scope).Adapters.Single().MacHex == accepted[0]);
        Check(!Encoding.UTF8.GetString(ManagedJson.WriteConfiguration(initial with {
            Adapters = [adapter with { MacHex = null }] }, scope)).Contains("mac_hex"));
        Reject(() => ManagedValidation.Validate(initial with { Adapters = [adapter with { MacHex = "00:FF:4B:E5:D8:FC" }] }, scope));
        Reject(() => ManagedValidation.Validate(initial with { Adapters = [adapter with { MacHex = "000000000000" }] }, scope));
        Reject(() => ManagedValidation.Validate(initial with { Adapters = [adapter with { MacHex = "010000000001" }] }, scope));
        Reject(() => ManagedValidation.Validate(initial with { Adapters = [
            adapter, new ManagedAdapter(Guid.NewGuid(), 1, "L3", AdapterKind.L3, accepted[0]) ] }, scope));
        Reject(() => ManagedValidation.CompareRevision(initial, initial with {
            Revision = 2, Adapters = [adapter with { MacHex = accepted[1] }] }, scope));
        var replacement = new ManagedAdapter(Guid.NewGuid(), 2, "L3", AdapterKind.L3, accepted[1]);
        Check(ManagedValidation.CompareRevision(initial, initial with {
            Revision = 2, Adapters = [adapter, replacement] }, scope) == RevisionDecision.NewRevision);
        Console.WriteLine($"PASS configurable MAC policy: {passed} checks, no Windows adapter changed.");
    }
}
