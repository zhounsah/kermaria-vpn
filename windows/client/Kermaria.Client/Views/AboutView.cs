using System.Reflection;
using System.Runtime.InteropServices;
using Kermaria.Client.Preferences;
using UserControl = System.Windows.Controls.UserControl;
namespace Kermaria.Client.Views;
public partial class AboutView : UserControl
{
 public ClientPreferences Preferences { get; }
 public Localization L { get; }
 public string AssemblyVersion => typeof(AboutView).Assembly.GetName().Version?.ToString() ?? L["Unavailable"];
 public string InformationalVersion => typeof(AboutView).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? L["Unavailable"];
 public string Runtime => RuntimeInformation.FrameworkDescription;
 public string OperatingSystem => $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})";
 public AboutView() : this(ClientPreferences.Load()) { }
 public AboutView(ClientPreferences preferences) { Preferences = preferences; L = new(preferences); InitializeComponent(); DataContext = this; }
}
