using System.Windows;
using Kermaria.Client;

internal static class InitialWindowBoundsTests
{
    internal static void Run()
    {
        if (!InitialWindowBounds.TryFit(new Rect(0, 0, 1024, 720), 1180, 820, 760, 540, out var small) ||
            small.Width != 1024 || small.Height != 720 || small.Left != 0 || small.Top != 0) throw new Exception("Fenêtre coupée en petite résolution");
        if (!InitialWindowBounds.TryFit(new Rect(-100, 40, 1920, 1040), 1180, 820, 760, 540, out var large) ||
            large.Width != 1180 || large.Height != 820 || large.Left != 270 || large.Top != 150) throw new Exception("Centrage incorrect");
        if (!InitialWindowBounds.TryFit(new Rect(0, 0, 640, 480), 1180, 820, 760, 540, out var tiny) ||
            tiny.MinWidth != 640 || tiny.MinHeight != 480 || tiny.Width != 640 || tiny.Height != 480) throw new Exception("Minimum hors écran");
        if (InitialWindowBounds.TryFit(Rect.Empty, 1180, 820, 760, 540, out _) ||
            InitialWindowBounds.TryFit(new Rect(0, 0, 1024, 720), double.NaN, 820, 760, 540, out _)) throw new Exception("Dimensions invalides acceptées");
    }
}
