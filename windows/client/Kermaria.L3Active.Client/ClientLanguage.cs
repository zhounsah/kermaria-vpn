namespace Kermaria.L3Active.Client;

internal static class ClientLanguage
{
    internal static string Text(string french, string english) =>
        System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "fr" ? french : english;
}
