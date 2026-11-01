using System.Windows;
namespace Kermaria.Client;
public partial class App : System.Windows.Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        if (e.Args.Contains("--agent-lab"))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            using var stop = new CancellationTokenSource();
            Console.CancelKeyPress += (_, args) => { args.Cancel = true; stop.Cancel(); };
            try { await Agent.RunAsync(stop.Token); } catch (OperationCanceledException) { }
            Shutdown(); return;
        }
        base.OnStartup(e);
        if (Environment.GetEnvironmentVariable("KVPN_UI_MOCK") == "LAB_ONLY") new MockWindow().Show();
        else new MainWindow().Show();
    }
}

