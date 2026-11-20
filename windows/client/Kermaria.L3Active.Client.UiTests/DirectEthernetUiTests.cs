using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class DirectEthernetUiTests
{
    internal static void Run(Window owner)
    {
        var card = new EthernetAdapter(Guid.NewGuid(), 12, "LAB_ONLY", "tap");
        string newPin = new('B', 64);
        var calls = new List<string>();
        var dialog = new DirectEthernetWindow((operation, request) =>
        {
            calls.Add(operation);
            if (operation == "EthernetAdapters" && request is null)
                return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "accepted", null, EthernetAdapters: [card]));
            if (operation == "ReviewDirectEthernetServer" && request is { CertificateSha256: null })
                return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "accepted", null,
                    DirectServer: new(request.Server, request.Port, "LAB_ONLY", newPin)));
            throw new Exception("La revue a tenté une opération inattendue.");
        }) { Owner = owner, Title = "LAB_ONLY — Revue de connexion directe" };
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
        T Field<T>(string name) => (T)typeof(DirectEthernetWindow).GetField(name, flags)!.GetValue(dialog)!;
        Exception? failure = null;
        owner.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
        {
            try
            {
                if (Field<ComboBox>("adapters").SelectedItem is not EthernetAdapter selected || selected != card)
                    throw new Exception("La seule carte TAP n’a pas été présélectionnée.");
                Field<TextBox>("server").Text = "vpn.example.test";
                Field<TextBox>("hub").Text = "hub-test";
                var oldEndpoint = new DirectEthernetConnection("vpn.example.test", 443, "hub-test", card.InterfaceGuid, new string('A', 64));
                typeof(DirectEthernetWindow).GetField("previous", flags)!.SetValue(dialog, new SavedEthernetConnection(Guid.NewGuid(), "LAB_ONLY", oldEndpoint, "fixture"));
                ((Task)typeof(DirectEthernetWindow).GetMethod("ReviewAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                if (Field<CheckBox>("approve").IsChecked != false || Field<Button>("connect").IsEnabled ||
                    !Field<TextBlock>("status").Text.Contains("a changé", StringComparison.Ordinal))
                    throw new Exception("Un certificat différent exige une nouvelle approbation.");
                if (!calls.SequenceEqual(new[] { "EthernetAdapters", "ReviewDirectEthernetServer" }))
                    throw new Exception("La revue a lancé une connexion.");
            }
            catch (Exception error) { failure = error; }
            finally { dialog.DialogResult = false; }
        }));
        dialog.ShowDialog();
        if (failure is not null) throw failure;
        Console.WriteLine("PASS WPF Ethernet direct : TAP unique présélectionné, revue sans identifiants, changement de certificat à confirmer.");
    }
}
