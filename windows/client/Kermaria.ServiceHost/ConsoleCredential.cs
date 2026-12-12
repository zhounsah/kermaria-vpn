using System.Security.Cryptography;
using System.Text;

internal static class ConsoleCredential
{
    internal static ConsoleCredentials Read()
    {
        if (Console.IsInputRedirected) throw new InvalidOperationException("Console interactive requise");
        Console.Error.Write("Compte VPN : ");
        string username = Console.ReadLine()?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(username) || username.Any(char.IsControl) || Encoding.UTF8.GetByteCount(username) > 512)
            throw new InvalidDataException("Compte invalide");
        Console.Error.Write("Mot de passe : ");
        char[] chars = new char[512];
        byte[]? plain = null;
        int length = 0;
        try
        {
            while (true)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Backspace) { if (length > 0) chars[--length] = '\0'; continue; }
                if (char.IsControl(key.KeyChar) || length == chars.Length) throw new InvalidDataException("Mot de passe invalide");
                chars[length++] = key.KeyChar;
            }
            Console.Error.WriteLine();
            if (length == 0) throw new InvalidDataException("Mot de passe absent");
            plain = new UTF8Encoding(false, true).GetBytes(chars, 0, length);
            if (plain.Length > 1024) throw new InvalidDataException("Mot de passe trop long");
            return new ConsoleCredentials(username, ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine));
        }
        finally
        {
            Array.Clear(chars);
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }
    }
}
