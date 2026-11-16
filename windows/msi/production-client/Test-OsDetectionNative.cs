// Compile with the .NET Framework csc without a supportedOS manifest to exercise
// the legacy version view. Only a restricted MSI handle and AppSearch are used.
// MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE prevents changes to machine state.
using System;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32;
internal static class OsDetectionNative {
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiOpenPackageExW(string path,uint options,out uint h);
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiGetPropertyW(uint h,string name,StringBuilder value,ref uint count);
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiSetPropertyW(uint h,string name,string value);
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiDoActionW(uint h,string action);
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern int MsiEvaluateConditionW(uint h,string condition);
    [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiGetActiveDatabase(uint h);
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiDatabaseOpenViewW(uint h,string query,out uint view);
    [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiViewExecute(uint view,uint record);
    [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiViewFetch(uint view,out uint record);
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiRecordGetStringW(uint record,uint field,StringBuilder value,ref uint count);
    [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiCloseHandle(uint h);
    static void Check(uint rc){if(rc!=0)throw new Exception("Restricted MSI read failed: "+rc);}
    static string Property(uint h,string name){uint n=2048;var value=new StringBuilder((int)n);Check(MsiGetPropertyW(h,name,value,ref n));return value.ToString();}
    static string ReadCondition(uint h){uint db=MsiGetActiveDatabase(h),view=0,record=0;try{
        Check(MsiDatabaseOpenViewW(db,"SELECT `Condition`, `Description` FROM `LaunchCondition`",out view));
        Check(MsiViewExecute(view,0));uint rc;while((rc=MsiViewFetch(view,out record))==0){
            try{uint n=2048;var description=new StringBuilder((int)n);Check(MsiRecordGetStringW(record,2,description,ref n));
                if(description.ToString().StartsWith("Windows x64 compatible",StringComparison.Ordinal)){n=2048;var text=new StringBuilder((int)n);Check(MsiRecordGetStringW(record,1,text,ref n));return text.ToString();}
            }finally{MsiCloseHandle(record);record=0;}
        }if(rc!=259)Check(rc);throw new Exception("Windows platform launch condition missing");
    }finally{if(record!=0)MsiCloseHandle(record);if(view!=0)MsiCloseHandle(view);if(db!=0)MsiCloseHandle(db);}}
    [STAThread] static int Main(string[] args){uint h=0;try{
        if(args.Length!=1)throw new Exception("Expected MSI path only");
        Check(MsiOpenPackageExW(args[0],1,out h));Check(MsiDoActionW(h,"AppSearch"));
        string condition=ReadCondition(h),build=Property(h,"KERMARIA_WINDOWS_BUILD"),nt64=Property(h,"VersionNT64"),type=Property(h,"MsiNTProductType");
        string actualBuild;using(var key=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")){actualBuild=Convert.ToString(key.GetValue("CurrentBuildNumber"));}
        if(build!=actualBuild)throw new Exception("AppSearch did not return the real 64-bit registry build");
        int expected=(!String.IsNullOrEmpty(nt64)&&Int32.Parse(actualBuild)>=22000)?1:0;
        if(MsiEvaluateConditionW(h,condition)!=expected)throw new Exception("Actual platform classification failed");
        Console.WriteLine("actualVersionNT64="+nt64+"; actualBuild="+build+"; actualProductType="+type+"; actualCondition="+expected);
        string[] invalidBuilds={"","19045","invalid"};foreach(var value in invalidBuilds){Check(MsiSetPropertyW(h,"KERMARIA_WINDOWS_BUILD",value));if(MsiEvaluateConditionW(h,condition)!=0)throw new Exception("Invalid/old build accepted");}
        Check(MsiSetPropertyW(h,"KERMARIA_WINDOWS_BUILD",build));foreach(var value in new[]{"2","3"}){Check(MsiSetPropertyW(h,"MsiNTProductType",value));if(MsiEvaluateConditionW(h,condition)!=(!String.IsNullOrEmpty(nt64)&&Int32.Parse(build)>=22000?1:0))throw new Exception("Supported server property fixture rejected");}
        Check(MsiSetPropertyW(h,"MsiNTProductType","1"));Check(MsiSetPropertyW(h,"VersionNT64",""));if(MsiEvaluateConditionW(h,condition)!=0)throw new Exception("32-bit property fixture accepted");
        Console.WriteLine("PASS restricted native AppSearch/current OS and four negative and two supported-server condition fixtures; no installation sequence, service or machine configuration executed");return 0;
    }catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}finally{if(h!=0)MsiCloseHandle(h);}}
}
