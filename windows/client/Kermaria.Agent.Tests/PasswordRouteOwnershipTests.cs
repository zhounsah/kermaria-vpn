using System.ComponentModel;
using System.Net;
using Kermaria.Agent;

internal static class PasswordRouteOwnershipTests
{
    private enum Effect { Success, FailWithoutMutation, FailWithRoute, FailObservation }

    private sealed class RouteApi : IWindowsRouteApi
    {
        internal readonly List<NativeIpv4Route> Routes = [];
        internal Effect Next;
        internal uint FailingDestination;
        internal int Deletes;
        private bool failNextList;
        public NativeIpv4Route[] List()
        {
            if (failNextList) { failNextList = false; throw new IOException("fixture observation failure"); }
            return Routes.ToArray();
        }
        public void Create(NativeIpv4Route route)
        {
            var effect = route.Destination == FailingDestination ? Next : Effect.Success;
            if (effect != Effect.FailWithoutMutation) Routes.Add(route);
            if (effect is Effect.FailWithoutMutation or Effect.FailWithRoute) throw new Win32Exception(5010);
            if (effect == Effect.FailObservation) failNextList = true;
        }
        public void Delete(NativeIpv4Route route) { Deletes++; Routes.Remove(route); }
    }

    private const string First = "10.77.2.2/32";
    private const string Second = "10.77.2.3/32";
    private static readonly uint SecondDestination = BitConverter.ToUInt32(IPAddress.Parse("10.77.2.3").GetAddressBytes());
    private static BetaNetworkRoutes Owner(RouteApi api) => new(17, IPAddress.Parse("10.77.1.1"), [], api);

    private static void ExpectFailedApply(BetaNetworkRoutes owner, string[] prefixes)
    {
        try { owner.Apply(prefixes); throw new Exception("route creation should fail"); }
        catch (Exception error) when (error is Win32Exception or IOException) { }
        try { owner.Apply(prefixes); throw new Exception("uncertain route was readopted"); }
        catch (InvalidDataException) { }
        try { owner.Check(); throw new Exception("uncertain route passed validation"); }
        catch (InvalidDataException) { }
    }

    internal static void Run()
    {
        foreach (var effect in new[] { Effect.FailWithRoute, Effect.FailObservation })
        {
            var api = new RouteApi { Next = effect, FailingDestination = SecondDestination };
            using var routes = Owner(api);
            ExpectFailedApply(routes, [First, Second]);
            bool refused = false;
            try { routes.Dispose(); }
            catch (AggregateException error)
            {
                refused = !ActiveConnectionPolicy.Retryable(error) && !PasswordReconnectIntent.IsTransient(error);
            }
            if (!refused || api.Deletes != 1 || api.Routes.Count != 1 || api.Routes[0].Destination != SecondDestination)
                throw new InvalidOperationException("Uncertain route must be preserved while confirmed route is retired");
        }

        {
            var api = new RouteApi { Next = Effect.FailWithoutMutation, FailingDestination = SecondDestination };
            using var routes = Owner(api);
            ExpectFailedApply(routes, [Second]);
            routes.Dispose();
            if (api.Deletes != 0 || api.Routes.Count != 0)
                throw new InvalidOperationException("Confirmed absent route must not be deleted");
        }

        {
            var api = new RouteApi { Next = Effect.FailWithRoute, FailingDestination = SecondDestination };
            using var routes = Owner(api);
            ExpectFailedApply(routes, [Second]);
            var replacement = api.Routes[0];
            replacement.NextHop++;
            api.Routes[0] = replacement;
            try { routes.Dispose(); throw new InvalidOperationException("Changed prefix must remain uncertain"); }
            catch (AggregateException) { }
            if (api.Deletes != 0 || api.Routes.Count != 1)
                throw new InvalidOperationException("Uncertain replacement was removed");
        }
        Console.WriteLine("PASS route cleanup: confirmed, absent, failed create, failed observation and competing prefix (doubles)");
    }
}
