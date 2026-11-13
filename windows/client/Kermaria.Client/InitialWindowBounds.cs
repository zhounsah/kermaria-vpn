using System.Windows;

namespace Kermaria.Client;

internal readonly record struct InitialWindowBounds(double Width, double Height, double MinWidth, double MinHeight, double Left, double Top)
{
    internal static bool TryFit(Rect workArea, double width, double height, double minWidth, double minHeight, out InitialWindowBounds result)
    {
        result = default;
        if (workArea.IsEmpty || !double.IsFinite(workArea.Left) || !double.IsFinite(workArea.Top) ||
            !double.IsFinite(workArea.Width) || !double.IsFinite(workArea.Height) || workArea.Width <= 0 || workArea.Height <= 0 ||
            !double.IsFinite(width) || !double.IsFinite(height) || !double.IsFinite(minWidth) || !double.IsFinite(minHeight) ||
            width <= 0 || height <= 0 || minWidth < 0 || minHeight < 0) return false;
        double boundedMinWidth = Math.Min(minWidth, workArea.Width), boundedMinHeight = Math.Min(minHeight, workArea.Height);
        double boundedWidth = Math.Max(boundedMinWidth, Math.Min(width, workArea.Width));
        double boundedHeight = Math.Max(boundedMinHeight, Math.Min(height, workArea.Height));
        result = new(boundedWidth, boundedHeight, boundedMinWidth, boundedMinHeight,
            workArea.Left + (workArea.Width - boundedWidth) / 2, workArea.Top + (workArea.Height - boundedHeight) / 2);
        return true;
    }
}
