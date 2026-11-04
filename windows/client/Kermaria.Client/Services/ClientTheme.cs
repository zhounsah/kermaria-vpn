using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Microsoft.Win32;
using Control = System.Windows.Controls.Control;
using Panel = System.Windows.Controls.Panel;
using Color = System.Windows.Media.Color;

namespace Kermaria.Client.Services;

/// <summary>Applique une palette locale réversible aux éléments visibles du client.</summary>
public sealed class ClientTheme : IDisposable
{
    readonly List<(DependencyObject Element, DependencyProperty Property, object Local, BindingBase? Binding)> changed = [];
    public void Apply(DependencyObject root, string theme)
    {
        Restore();
        bool dark = theme == "dark" || theme == "system" && IsSystemDark();
        if (dark) Visit(root);
    }
    static bool IsSystemDark()
    {
        try { return Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is int value && value == 0; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { return false; }
    }
    void Visit(DependencyObject item)
    {
        if (item is Border) Change(item, Border.BackgroundProperty, false);
        if (item is Panel) Change(item, Panel.BackgroundProperty, false);
        if (item is Control) { Change(item, Control.BackgroundProperty, false); Change(item, Control.ForegroundProperty, true); }
        if (item is TextBlock) Change(item, TextBlock.ForegroundProperty, true);
        foreach (var child in LogicalTreeHelper.GetChildren(item).OfType<DependencyObject>()) Visit(child);
    }
    void Change(DependencyObject element, DependencyProperty property, bool foreground)
    {
        if (element.GetValue(property) is not SolidColorBrush brush) return;
        var c = brush.Color;
        if (c.A == 0) return;
        // Les couleurs de marque et les avertissements restent distincts de la palette neutre.
        int min = Math.Min(c.R, Math.Min(c.G, c.B)), max = Math.Max(c.R, Math.Max(c.G, c.B));
        if (max - min > 70) return;
        if (foreground ? max > 170 : min < 190) return;
        changed.Add((element, property, element.ReadLocalValue(property), BindingOperations.GetBindingBase(element, property)));
        element.SetCurrentValue(property, foreground ? new SolidColorBrush(Color.FromRgb(230, 237, 245)) : new SolidColorBrush(Color.FromRgb(36, 45, 60)));
    }
    void Restore()
    {
        foreach (var (element, property, local, binding) in changed)
        {
            if (binding is not null) BindingOperations.SetBinding(element, property, binding);
            else if (local == DependencyProperty.UnsetValue) element.ClearValue(property);
            else element.SetValue(property, local);
        }
        changed.Clear();
    }
    public void Dispose() => Restore();
}
