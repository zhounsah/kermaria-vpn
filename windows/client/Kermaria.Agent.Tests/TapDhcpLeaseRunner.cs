internal static class TapDhcpLeaseRunner
{
#if TAP_DHCP_STANDALONE
    private static async Task Main() { await TapDhcpLeaseLifecycleTests.Run(); await TapWindows6QuicBridgeLabTests.RunAsync(); }
#endif
}
