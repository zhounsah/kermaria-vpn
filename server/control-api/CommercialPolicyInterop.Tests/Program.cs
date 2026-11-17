using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static CommercialPolicyAuthoringApi;

// Independent serialization/preparation fixture. Never creates an issuer,
// signs a policy, installs trust, or changes a service.
if(args.Length!=2||!Path.IsPathFullyQualified(args[0])||!File.Exists(args[0])||!Path.IsPathFullyQualified(args[1]))throw new ArgumentException("Existing helper and independent fixture directory required");
string helper=args[0],root=args[1];
if(Directory.Exists(root))throw new InvalidOperationException("Fresh independent fixture directory required");
Directory.CreateDirectory(root);
var json=new JsonSerializerOptions{PropertyNamingPolicy=JsonNamingPolicy.SnakeCaseLower};
string Hash(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
async Task<(int Exit,JsonDocument? Result)> Run(object input)
{
 var start=new ProcessStartInfo(helper){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
 using var process=Process.Start(start)??throw new InvalidOperationException("Helper unavailable");
 var stdout=process.StandardOutput.ReadToEndAsync();var stderr=process.StandardError.ReadToEndAsync();
 await process.StandardInput.BaseStream.WriteAsync(JsonSerializer.SerializeToUtf8Bytes(input,json));process.StandardInput.Close();
 try{await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));}
 catch{try{process.Kill(true);}catch{}throw;}
 string output=await stdout;_=await stderr;
 return(process.ExitCode,process.ExitCode==0?JsonDocument.Parse(output):null);
}
ulong now=(ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var policy=new Policy(2,false,"fixture-org",1,now,now+604800,1,1,[],[],[],null,[]);
var hashed=await Run(new{action="hash_policy",policy});
using var hashResult=hashed.Result??throw new InvalidOperationException("Typed policy rejected by Rust");
string policyHash=hashResult.RootElement.GetProperty("policySha256").GetString()!;
var approval=new Approval(3,"PRODUCTION_NEW_INSTALLATION","CREATE_ISSUER","fixture-authority","fixture-org","fixture-owner","fixture-custodian",now,now+14400,policyHash,new string('a',64),null,null,new string('b',64),[],[],now+604800);
var request=new IssuerRequest(policy,approval,Path.Combine(root,"issuer.dpapi"),Path.Combine(root,"issuer.pub"));
var first=await Run(new{action="prepare_create_issuer",request});
using var prepared=first.Result??throw new InvalidOperationException("Typed v3 approval rejected by Rust");
if(prepared.RootElement.GetProperty("policySha256").GetString()!=policyHash||prepared.RootElement.GetProperty("approvalSha256").GetString()!=Hash(JsonSerializer.SerializeToUtf8Bytes(approval,json)))throw new InvalidOperationException("Cross-language approval bytes mismatch");
var repeated=await Run(new{action="prepare_create_issuer",request});
using var repeatResult=repeated.Result??throw new InvalidOperationException("Repeated preparation rejected");
if(repeatResult.RootElement.GetProperty("confirmationSha256").GetString()!=prepared.RootElement.GetProperty("confirmationSha256").GetString())throw new InvalidOperationException("Confirmation digest not stable for exact request");
foreach(var invalid in new[]{approval with{PolicyExpiresAt=now+604801},approval with{ExpiresAt=now+14401},approval with{PolicyExpiresAt=null},approval with{Version=2}})
{
 var refused=await Run(new{action="prepare_create_issuer",request=request with{Approval=invalid}});
 refused.Result?.Dispose();if(refused.Exit==0)throw new InvalidOperationException("Invalid approval accepted");
}
var legacyPolicy=policy with{ExpiresAt=now+3600};
var legacyHash=await Run(new{action="hash_policy",policy=legacyPolicy});
using var legacyHashResult=legacyHash.Result??throw new InvalidOperationException("Legacy policy rejected");
var legacy=approval with{Version=2,ExpiresAt=now+3600,PolicyExpiresAt=null,PolicySha256=legacyHashResult.RootElement.GetProperty("policySha256").GetString()!};
if(Encoding.UTF8.GetString(JsonSerializer.SerializeToUtf8Bytes(legacy,json)).Contains("policy_expires_at"))throw new InvalidOperationException("Legacy optional field was emitted");
var old=await Run(new{action="prepare_create_issuer",request=request with{Policy=legacyPolicy,Approval=legacy}});
using var legacyPrepared=old.Result??throw new InvalidOperationException("Legacy typed approval rejected");
if(legacyPrepared.RootElement.GetProperty("approvalSha256").GetString()!=Hash(JsonSerializer.SerializeToUtf8Bytes(legacy,json)))throw new InvalidOperationException("Legacy approval bytes mismatch");
if(Directory.EnumerateFileSystemEntries(root).Any())throw new InvalidOperationException("Preparation created custody material");
Console.WriteLine("PASS .NET to Rust typed v3 seven-day preparation, exact approval hash, stable review digest, four invalid approvals, legacy v2 byte hash; no key or trust created");
