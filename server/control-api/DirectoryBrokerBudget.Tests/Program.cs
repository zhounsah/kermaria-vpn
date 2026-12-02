var now = DateTimeOffset.FromUnixTimeSeconds(1800000000);
string Key(string tenant, string hub, string username) => DirectoryBrokerAttemptBudget.PresentedKey(tenant, hub, username);
if (Key("t", "h", "local\\Alice") != Key("t", "h", "local\\alice")) throw new Exception("local name was not normalized");
if (Key("t", "h", "local\\alice") == Key("t", "h", "LOCAL\\alice")) throw new Exception("local and directory identities collided");
if (Key("t", "h", "Alice") != Key("t", "other", "alice")) throw new Exception("directory identity varied with hub");
var earlyRegression = new FixtureBudget();
int preparations = 0;
for (int i = 0; i < 100; i++)
    if (earlyRegression.TryEnter(Key("tenant-a", "hub-a", "local\\alice"), now)) preparations++;
if (preparations != 1) throw new Exception("repeated presented identity reached preparation");
if (!earlyRegression.TryEnter(Key("tenant-b", "hub-a", "local\\alice"), now)) throw new Exception("another tenant was throttled");
if (!earlyRegression.TryEnter(Key("tenant-a", "hub-b", "local\\alice"), now)) throw new Exception("another hub was throttled");
if (!earlyRegression.TryEnter(Key("tenant-a", "hub-a", "local\\bob"), now)) throw new Exception("another account was throttled");
if (earlyRegression.TryEnter(Key("tenant-a", "hub-a", "local\\ALICE"), now.AddSeconds(2))) throw new Exception("early cooldown shortened");
if (!earlyRegression.TryEnter(Key("tenant-a", "hub-a", "local\\Alice"), now.AddSeconds(3))) throw new Exception("early cooldown did not expire");
var earlyGlobal = new FixtureBudget();
for (int i = 0; i < 60; i++)
    if (!earlyGlobal.TryEnter("identity-" + i, now)) throw new Exception("early quota shortened");
if (earlyGlobal.TryEnter("other", now) || earlyGlobal.TryEnter("other", now.AddMinutes(1)))
    throw new Exception("early quota bypassed or shortened");
if (!earlyGlobal.TryEnter("other", now.AddMinutes(1).AddTicks(1))) throw new Exception("early quota did not expire");
var concurrentEarly = new FixtureBudget();
int earlyAccepted = 0;
Parallel.For(0, 1000, i => { if (concurrentEarly.TryEnter("identity-" + i, now)) Interlocked.Increment(ref earlyAccepted); });
if (earlyAccepted != 60) throw new Exception("concurrent early quota bypassed");
var concurrentRepeated = new FixtureBudget();
earlyAccepted = 0;
Parallel.For(0, 1000, i => { if (concurrentRepeated.TryEnter("same", now)) Interlocked.Increment(ref earlyAccepted); });
if (earlyAccepted != 1) throw new Exception("concurrent presented identity quota bypassed");
var aliases = new FixtureBudget();
if (!aliases.TryEnter("tenant/hub/alias-a", now) || !aliases.TryReserve("tenant/provider/shared", now)) throw new Exception("first provider attempt denied");
if (!aliases.TryEnter("tenant/hub/alias-b", now)) throw new Exception("distinct alias denied before resolution");
if (aliases.TryReserve("tenant/provider/shared", now)) throw new Exception("shared provider cooldown bypassed by alias");
if (!aliases.TryEnter("tenant/hub/other", now) || !aliases.TryReserve("tenant/provider/other", now)) throw new Exception("refused alias exhausted effective budget");
var endToEnd = new FixtureBudget();
bool Attempt(string presented, string resolved) => endToEnd.TryEnter(presented, now) && endToEnd.TryReserve(resolved, now);
if (!Attempt("account-a", "resolved-a")) throw new Exception("first combined attempt denied");
for (int i = 0; i < 59; i++)
    if (Attempt("account-a", "resolved-a")) throw new Exception("combined duplicate accepted");
if (!Attempt("account-b", "resolved-b")) throw new Exception("duplicates exhausted another account's budget");
var budget = new FixtureBudget();
if (!budget.TryReserve("account-a", now)) throw new Exception("first attempt denied");
for (int i = 0; i < 59; i++)
    if (budget.TryReserve("account-a", now)) throw new Exception("account cooldown bypassed");
if (!budget.TryReserve("account-b", now)) throw new Exception("cooldown refusals exhausted global budget");
if (budget.TryReserve("account-a", now.AddSeconds(2))) throw new Exception("account cooldown shortened");
if (!budget.TryReserve("account-a", now.AddSeconds(3))) throw new Exception("account cooldown did not expire");

var global = new FixtureBudget();
for (int i = 0; i < 60; i++)
    if (!global.TryReserve("account-" + i, now)) throw new Exception("global quota shortened");
if (global.TryReserve("another", now)) throw new Exception("global quota bypassed");
if (global.TryReserve("another", now.AddMinutes(1))) throw new Exception("global boundary shortened");
if (!global.TryReserve("another", now.AddMinutes(1).AddTicks(1))) throw new Exception("global quota did not expire");

var concurrent = new FixtureBudget();
int accepted = 0;
Parallel.For(0, 100, i => { if (concurrent.TryReserve("same-account", now)) Interlocked.Increment(ref accepted); });
if (accepted != 1) throw new Exception("account reservation is not atomic");
var concurrentGlobal = new FixtureBudget();
accepted = 0;
Parallel.For(0, 100, i => { if (concurrentGlobal.TryReserve("account-" + i, now)) Interlocked.Increment(ref accepted); });
if (accepted != 60) throw new Exception("global reservation is not atomic");
Console.WriteLine("PASS directory broker account/global quotas and concurrent reservation");

sealed class FixtureBudget
{
    private sealed class Clock : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref ticks);
        internal void Set(DateTimeOffset now) => Interlocked.Exchange(ref ticks, now.UtcTicks);
    }
    private readonly Clock clock = new();
    private readonly DirectoryBrokerAttemptBudget inner;
    internal FixtureBudget() => inner = new(clock);
    internal bool TryEnter(string key, DateTimeOffset now) { clock.Set(now); return inner.TryEnter(key); }
    internal bool TryReserve(string key, DateTimeOffset now) { clock.Set(now); return inner.TryReserve(key); }
}
