using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class ConnectionSelectionTests
{
    internal static void Run()
    {
        int checks = 0;
        void Check(bool ok) { checks++; if (!ok) throw new Exception($"Connection selection check {checks} failed"); }
        var first = new ClientProfile("office", "Office", "vpn.example.test", "org", "", [],
            "DirectoryPassword", Hub: "ethernet", ProfileHash: new string('A', 64));
        var info = new ClientInfo(null, null, "unconfigured", null, null, "Stopped", [first], [], Protocols: VpnProtocols.Catalog());
        var selection = new ConnectionSelection();
        selection.Refresh(info with { Profiles = [] });
        Check(selection.Selected is null);
        selection.Refresh(info);
        Check(selection.Selected == first); // Only chooses; never requests Connect.
        Check(ConnectionSelection.Choices(info).Single().Label.Contains(first.Server!));
        Check(ConnectionSelection.Choices(info).Single().Label.Contains(first.Hub!));
        Check(ConnectionSelection.Choices(info with { Protocols = null }).Length == 0);
        Check(ConnectionSelection.Choices(info with { Profiles = [first with { Server = "" }] }).Length == 0);
        Check(ConnectionSelection.Choices(info with { Profiles = [first with { Organization = "" }] }).Length == 0);
        Check(ConnectionSelection.Choices(info with { Profiles = [first with { Hub = null }] }).Length == 0);

        var second = first with { Id = "other", Organization = "other-org", Server = "other.example.test" };
        var several = info with { Profiles = [first, second] };
        var undecided = new ConnectionSelection();
        undecided.Refresh(several);
        Check(undecided.Selected is null);
        undecided.Choose(several, second.Id);
        Check(undecided.Selected == second);
        undecided.Refresh(several with { Profiles = [second, first] });
        Check(undecided.Selected == second);
        Check(ConnectionSelection.Choices(several).Select(choice => choice.Label).Distinct().Count() == 2);
        var imposed = several with { PresentationPolicy = new(false, first.Id, false, false) };
        var managed = new ConnectionSelection();
        managed.Refresh(imposed);
        Check(managed.Selected == first && ConnectionSelection.Choices(imposed).Length == 1);
        managed.Choose(imposed, second.Id);
        Check(managed.Selected is null);

        // Removal never silently replaces the target, even on later timer ticks.
        selection.Refresh(info with { Profiles = [second] });
        Check(selection.Selected is null);
        selection.Refresh(info with { Profiles = [second] });
        Check(selection.Selected is null);
        selection.Choose(info with { Profiles = [second] }, second.Id);
        Check(selection.Selected == second);

        foreach (var rebound in new[] { first with { Server = "new.example.test" },
            first with { Hub = "new" }, first with { Organization = "new" },
            first with { Protocol = VpnProtocols.Ikev2 }, first with { Authentication = "CommercialCertificate" },
            first with { EthernetDhcp = true }, first with { ProfileHash = new string('B', 64) } })
        {
            var target = new ConnectionSelection(); target.Refresh(info);
            var changed = info with { Profiles = [rebound] };
            target.Refresh(changed); Check(target.Selected is null);
            target.Refresh(changed); Check(target.Selected is null);
            target.Choose(changed, rebound.Id); Check(target.Selected == rebound);
        }
        undecided.Invalidate(); undecided.Refresh(info);
        Check(undecided.Selected is null);
        Check(ConnectionSelection.CanChooseLayer(first));
        Check(ConnectionSelection.CanChooseLayer(first with { Authentication = "CommercialCertificate" }));
        Check(!ConnectionSelection.CanChooseLayer(first with { Authentication = "Kerberos" }));
        Check(!ConnectionSelection.CanChooseLayer(first with { Protocol = VpnProtocols.Ikev2 }));
        Check(!ConnectionSelection.CanChooseLayer(null));
        Check(ConnectionSelection.CanStart(first));
        Check(ConnectionSelection.AccountName("alice", true) == @"local\alice");
        Check(ConnectionSelection.AccountName(@"local\alice", true) == @"local\alice");
        Check(ConnectionSelection.AccountName(" alice ", true) == @"local\alice");
        Check(ConnectionSelection.AccountName("alice@example.test", true) is null);
        Check(ConnectionSelection.AccountName(@"DOMAIN\alice", true) is null);
        Check(ConnectionSelection.AccountName(new string('a', 65), true) is null);
        Check(ConnectionSelection.AccountName("alice", false) == "alice");
        Check(ConnectionSelection.AccountName("alice@example.test", false) == "alice@example.test");
        Check(ConnectionSelection.AccountName(@"local\alice", false) == @"local\alice");
        Check(!ConnectionSelection.CanStart(first with { ProfileHash = null }));
        Check(!ConnectionSelection.CanStart(first with { ProfileHash = "bad" }));
        Check(!ConnectionSelection.CanStart(null));
        Check(ConnectionSelection.CanStart(first with { Protocol = VpnProtocols.Ikev2, ProfileHash = null }));
        Check(ConnectionSelection.LayerFor(first, 3) == 3);
        Check(ConnectionSelection.LayerFor(first, 2) == 2);
        Check(ConnectionSelection.LayerFor(first with { EthernetDhcp = true }, 3) == 2);
        Check(ConnectionSelection.LayerFor(first with { EthernetDhcp = true }, 2) == 2);
        Check(ConnectionSelection.LayerFor(first with { Protocol = VpnProtocols.Ikev2 }, 3) == 3);
        var adapter = new EthernetAdapter(Guid.NewGuid(), 7, "LAB_ONLY");
        var other = adapter with { InterfaceGuid = Guid.NewGuid(), InterfaceIndex = 8 };
        Check(ConnectionSelection.SelectAdapter([adapter], null) == adapter.InterfaceGuid);
        Check(ConnectionSelection.SelectAdapter([adapter, other], null) is null);
        Check(ConnectionSelection.SelectAdapter([adapter, other], other.InterfaceGuid) == other.InterfaceGuid);
        Check(ConnectionSelection.SelectAdapter([adapter], other.InterfaceGuid) is null);
        Check(ConnectionSelection.SelectAdapter([], adapter.InterfaceGuid) is null);
        Check(ConnectionSelection.SelectAdapter(null, adapter.InterfaceGuid) is null);
        Console.WriteLine($"PASS : {checks} connection choice checks, target changes require confirmation, L2 choice and adapter ambiguity (fixtures, no network).");
    }
}
