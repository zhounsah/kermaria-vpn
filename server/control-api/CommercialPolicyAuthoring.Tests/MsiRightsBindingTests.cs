using System.Reflection;

internal static class MsiRightsBindingTests
{
    internal static void Run()
    {
        const BindingFlags Static = BindingFlags.Static | BindingFlags.NonPublic;
        var product = typeof(EngineProvisionApi);
        var type = product.GetNestedType("MsiRightsBinding", BindingFlags.NonPublic)!;
        var envelope = product.GetNestedType("AuthenticatedMsiRightsBinding", BindingFlags.NonPublic)!;
        var sign = product.GetMethod("ComputeMsiRightsMac", Static)!;
        var verify = product.GetMethod("ValidMsiRightsBinding", Static)!;
        byte[] key = Enumerable.Repeat((byte)9, 32).ToArray();
        string id = new('a', 32);
        string scope = new('b', 64), engine = new('c', 64), marker = new('d', 64), manifest = new('e', 64);
        object Message(string receipt, string target, bool restart) => Activator.CreateInstance(type,
            "kermaria-msi-local-rights-binding-v1", id, receipt, scope, engine, marker, manifest, target, restart)!;
        object original = Message(new('1', 64), new('2', 64), true);
        string mac = (string)sign.Invoke(null, [original, key])!;
        object Wrap(object body) => Activator.CreateInstance(envelope, body, mac)!;
        bool Accept(object record, byte[] material, string transaction, string priorScope,
            string engineHash, string markerHash, string packageHash) =>
            (bool)verify.Invoke(null, [record, material, transaction, priorScope, engineHash, markerHash, packageHash])!;
        int checks = 0;
        void Check(bool condition, string detail)
        {
            if (!condition) throw new InvalidDataException(detail);
            checks++;
        }
        object valid = Wrap(original);
        Check(Accept(valid, key, id, scope, engine, marker, manifest), "MSI continuity proof was rejected.");
        Check(!Accept(Wrap(Message(new('3', 64), new('2', 64), true)), key, id, scope, engine, marker, manifest),
            "A different receipt must invalidate the proof.");
        Check(!Accept(Wrap(Message(new('1', 64), new('3', 64), true)), key, id, scope, engine, marker, manifest),
            "A different publication must invalidate the proof.");
        Check(!Accept(Wrap(Message(new('1', 64), new('2', 64), false)), key, id, scope, engine, marker, manifest),
            "The original service startup decision must be authenticated.");
        Check(!Accept(valid, new byte[32], id, scope, engine, marker, manifest), "A different journal key was accepted.");
        Check(!Accept(valid, key, new('3', 32), scope, engine, marker, manifest), "A second installer transaction reused the proof.");
        Check(!Accept(valid, key, id, new('3', 64), engine, marker, manifest), "A different prior scope reused the proof.");
        Check(!Accept(valid, key, id, scope, new('3', 64), marker, manifest), "A different engine configuration reused the proof.");
        Check(!Accept(valid, key, id, scope, engine, new('3', 64), manifest), "A different ownership marker reused the proof.");
        Check(!Accept(valid, key, id, scope, engine, marker, new('3', 64)), "A different installed manifest reused the proof.");
        Console.WriteLine($"PASS : {checks} MSI rights continuity binding checks");
    }
}
