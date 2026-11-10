internal static class NativeHubAddressPlanTests
{
    internal static void Run()
    {
        static void Require(bool value, string message) { if (!value) throw new Exception(message); }
        static void Reject(Action action) { try { action(); } catch (Exception e) when (e is InvalidDataException or ArgumentException) { return; } throw new Exception("Conflit d'adresses accepte"); }
        var peer = new NetworkPeerBinding("client-one", new('A', 64), new('B', 64), "10.42.0.1", "10.42.0.2", "020000000001", "020000000002", "hub-one", 1, 2, 10);
        var bindings = new NetworkBindings("kermaria-network-bindings-v1", "org-one", [peer]);
        var networks = new[] { new NetworkAccessNetwork("lan", "LAN", 100, "192.168.100.0/24") };
        NativeHubAddressPlan Plan(string pool = "10.42.0.0/24", NetworkBindings? b = null, string[]? others = null,
            NetworkAccessNetwork[]? n = null, string hub = "hub-one") =>
            NativeHubAddressPlanning.Plan("org-one", hub, pool, ["hub-one"], b ?? bindings, n ?? networks, others ?? []);
        var plan = Plan();
        Require(plan.State == "planned_not_applied" && plan.ExistingReservations.SequenceEqual(["10.42.0.0/30"]), "Reservation /30 existante perdue");
        Require(plan.Ras.Prefix == "10.42.0.64/26" && plan.WireGuard.Prefix == "10.42.0.128/26", "Decoupage instable ou superpose");
        Require(plan.Ras.GatewayIp == "10.42.0.65" && plan.Ras.FirstClientIp == "10.42.0.66" && plan.Ras.LastClientIp == "10.42.0.126" && plan.Ras.AddressCapacity == 61, "Reseau/broadcast/passerelle distribues comme client");
        Require(plan.Ras.Protocols.SequenceEqual(["ikev2", "l2tp_ipsec"]), "Pools RAS dupliques par protocole");
        Require(System.Text.Json.JsonSerializer.Serialize(Plan()) == System.Text.Json.JsonSerializer.Serialize(plan), "Plan non deterministe");
        Reject(() => Plan(pool: "10.42.0.1/24"));
        Reject(() => Plan(pool: "0.0.0.0/0"));
        Reject(() => Plan(pool: "8.8.8.0/24"));
        Reject(() => Plan(pool: "10.42.0.0/30"));
        Reject(() => Plan(pool: "192.168.100.0/24"));
        Reject(() => Plan(others: ["10.42.0.128/25"]));
        Reject(() => Plan(hub: "absent"));
        Reject(() => Plan(b: bindings with { Organization = "foreign" }));
        Reject(() => Plan(b: bindings with { Peers = [peer with { GatewayIp = "10.42.0.6" }] }));
        var smaller = Plan(pool: "10.42.0.0/28");
        Require(smaller.Ras.Prefix == "10.42.0.4/30" && smaller.WireGuard.Prefix == "10.42.0.8/30" && smaller.Ras.AddressCapacity == 1, "Petit pool ou reservation invalide");
        Console.WriteLine("PASS : plan IPv4 par hub, reservations existantes, pools RAS partages et refus des conflits ; aucune adresse attribuee");
    }
}
