using Kermaria.Agent;

internal static class DriverProtocolLabTests
{
    internal static void Run()
    {
        var instance = new byte[16]; instance[0] = 1;
        var organization = new byte[16]; organization[0] = 2;
        var expected = new byte[56];
        "KVK1"u8.CopyTo(expected); expected[4] = 1; expected[5] = 1;
        expected[8] = 1; expected[24] = 2; expected[40] = 1;
        if (!DriverProtocolLab.TxPull(instance, organization, 1).SequenceEqual(expected)) throw new Exception("TX contract vector mismatch");
        var frame = new byte[60]; frame[0] = 0xaa;
        expected[5] = 2; expected[48] = 60;
        var rx = DriverProtocolLab.RxPush(instance, organization, 1, frame);
        if (!rx.AsSpan(0, 56).SequenceEqual(expected) || !rx.AsSpan(56).SequenceEqual(frame)) throw new Exception("RX contract vector mismatch");
        _ = DriverProtocolLab.RxPush(instance, organization, 1, new byte[1518]);
        if (!DriverProtocolLab.IsUntaggedAccessFrame(new byte[60]) ||
            !DriverProtocolLab.IsUntaggedAccessFrame(new byte[1514]) ||
            DriverProtocolLab.IsUntaggedAccessFrame(new byte[59]) ||
            DriverProtocolLab.IsUntaggedAccessFrame(new byte[1515]))
            throw new Exception("Access MTU mismatch");
        var tagged = new byte[60]; tagged[12] = 0x81; tagged[13] = 0x00;
        if (DriverProtocolLab.IsUntaggedAccessFrame(tagged)) throw new Exception("802.1Q accepted");
        tagged[12] = 0x88; tagged[13] = 0xa8;
        if (DriverProtocolLab.IsUntaggedAccessFrame(tagged)) throw new Exception("802.1ad accepted");
        ExpectInvalid(() => DriverProtocolLab.RxPush(instance, organization, 1, new byte[59]));
        ExpectInvalid(() => DriverProtocolLab.RxPush(instance, organization, 1, new byte[1519]));
        ExpectInvalid(() => DriverProtocolLab.TxPull(new byte[16], organization, 1));
        ExpectInvalid(() => DriverProtocolLab.TxPull(instance, new byte[15], 1));
        ExpectInvalid(() => DriverProtocolLab.TxPull(instance, organization, 0));
        Console.WriteLine("OK: LAB_ONLY service codec fixed vectors and rejected bounds (no device)");
    }

    private static void ExpectInvalid(Action action)
    {
        try { action(); } catch (ArgumentException) { return; }
        throw new Exception("Invalid contract input accepted");
    }
}
