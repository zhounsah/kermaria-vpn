using System.Windows;

namespace Kermaria.Server.Admin;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        bool english = args.Contains("--en", StringComparer.Ordinal);
        string? endpoint = args.FirstOrDefault(argument => !argument.StartsWith("--", StringComparison.Ordinal));
        new Application().Run(new AdministrationWindow(english, endpoint));
    }
}
