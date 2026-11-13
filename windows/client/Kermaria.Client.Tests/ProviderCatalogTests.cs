using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Kermaria.Client;
using Kermaria.Client.Services;
using Kermaria.Client.ViewModels;
using Kermaria.Client.Views;

public static class ProviderCatalogTests
{
    private sealed class Service : IPilotControlService
    {
        public readonly List<string> Operations = [];
        public bool Fail;
        public Task<PilotReply> SendAsync(string operation, string? profileId = null, Guid? commandId = null, Guid? sessionId = null)
        {
            Operations.Add(operation);
            if (Fail) throw new IOException("service absent");
            if (operation is not ("list" or "status")) throw new InvalidOperationException("Unexpected action");
            // The generic session status has no provider identity.
            return Task.FromResult(new PilotReply("accepted", "Connected", DateTimeOffset.UtcNow, [], Guid.NewGuid(), null, "unlisted"));
        }
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static IEnumerable<T> Descendants<T>(DependencyObject root) where T : DependencyObject
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match) yield return match;
            foreach (var descendant in Descendants<T>(child)) yield return descendant;
        }
    }
    public static async Task RunAsync()
    {
        try { await PilotControlClient.SendAsync("providers"); throw new Exception("Unsupported IPC operation accepted"); }
        catch (ArgumentException) { }
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                var service = new Service();
                using var vm = new MainViewModel(service);
                var view = new ProviderCatalogView { DataContext = vm };
                view.Measure(new Size(900, 500)); view.Arrange(new Rect(0, 0, 900, 500)); view.UpdateLayout();
                var list = (ItemsControl)view.FindName("protocols");
                var description = (TextBlock)view.FindName("explanation");
                Check(list.Items.Count == 6 && vm.ProtocolCatalog.SequenceEqual(["QUIC", "IKEv2", "L2TP/IPsec", "OpenVPN", "SSTP", "WireGuard"]), "Catalogue labels");
                Check(description.Text.Contains("ne fournit pas") && Descendants<TextBlock>(view).Count(t => t.Text == "Indisponible") == 6, "Unavailable rendered for every protocol");
                Check(!Descendants<Button>(view).Any(), "No provider switch controls");
                vm.RefreshAsync().GetAwaiter().GetResult();
                Check(vm.State == "Connected" && vm.ProtocolUnavailableText == "Indisponible" && vm.Profiles.Count == 0, "Session status must not become a provider observation");
                Check(service.Operations.SequenceEqual(["list", "status"]), "No provider or switch IPC request");
                service.Fail = true;
                vm.RefreshAsync().GetAwaiter().GetResult();
                Check(vm.State == "Unavailable" && vm.ProtocolUnavailableText == "Indisponible" && vm.Profiles.Count == 0 && !vm.ConnectCommand.CanExecute(null), "Unavailable service fails closed");
                vm.IsEnglish = true;
                view.UpdateLayout();
                Check(description.Text.Contains("does not report") && Descendants<TextBlock>(view).Count(t => t.Text == "Unavailable") == 6, "English bindings");
                done.SetResult();
            }
            catch (Exception ex) { done.SetException(ex); }
        });
        thread.SetApartmentState(ApartmentState.STA); thread.Start();
        await done.Task;
        Console.WriteLine("Sprint 12.7 : catalogue WPF indisponible et refus IPC OK (doubles)");
    }
}
