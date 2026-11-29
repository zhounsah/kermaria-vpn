using System;
using System.Runtime.InteropServices;

namespace Kermaria.NativeGateway.Policy;

/// <summary>
/// Interopérabilité WFP user-mode, ABI Windows x64. Aucun appel n'est effectué à l'initialisation.
/// Les méthodes retournent le code DWORD natif (zéro indique le succès), pas GetLastError.
/// Les pointeurs d'entrée et leurs données doivent rester valides jusqu'au retour de l'appel.
/// Les pointeurs renvoyés par Get sont détenus par WFP : libérer uniquement leur racine
/// avec FwpmFreeMemory0(ref pointer), après avoir fini de lire tous leurs pointeurs internes.
/// Les handles de moteur sont détenus par l'appelant et fermés avec FwpmEngineClose0.
/// Une transaction commencée doit être explicitement validée ou annulée ; les appels Add/Delete
/// modifient réellement le système si invoqués. Ce fichier ne définit aucune politique de sécurité.
/// </summary>
public static class WfpNative
{
    public static readonly Guid ConditionSourceInterfaceIndex = new("2311334d-c92d-45bf-9496-edf447820e2d");
    public static readonly Guid ConditionIpLocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    public static readonly Guid ConditionIpForwardInterface = new("1076b8a5-6323-4c5e-9810-e8d3fc9e6136");
    public static readonly Guid ConditionFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    public const uint ConditionFlagIpsecSecured = 0x00000002;
    public const uint RpcCAuthnWinnt = 10;
    public const uint SessionFlagDynamic = 0x00000001;
    public const uint TransactionFlagReadOnly = 0x00000001;
    public const uint ProviderFlagPersistent = 0x00000001;
    public const uint SublayerFlagPersistent = 0x00000001;
    public const uint FilterFlagPersistent = 0x00000001;
    public const uint FilterFlagHasProviderContext = 0x00000004;
    public const uint ActionBlock = 0x00001001;
    public const uint ActionPermit = 0x00001002;

    // Identifiants publics définis dans fwpmu.h du SDK Windows.
    public static readonly Guid LayerIpForwardV4 = new("a82acc24-4ee1-4ee1-b465-fd1d25cb10a4");
    public static readonly Guid LayerInboundTransportV4 = new("5926dfc8-e3cf-4426-a283-dc393f5d0f9d");
    public static readonly Guid ConditionIpSourceAddress = new("ae96897e-2e94-4bc9-b313-b27ee80e574d");
    public static readonly Guid ConditionIpDestinationAddress = new("2d79133b-b390-45c6-8699-acaceaafed33");
    // fwpmu.h définit ICMP_TYPE comme alias de IP_LOCAL_PORT.
    public static readonly Guid ConditionIcmpType = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid LayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid LayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid LayerAleAuthRecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid LayerAleAuthRecvAcceptV6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");
    public static readonly Guid ConditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid ConditionIpLocalAddress = new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
    public static readonly Guid ConditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid ConditionIpLocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid ConditionIpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");

    public enum DataType : int
    {
        Empty = 0, UInt8 = 1, UInt16 = 2, UInt32 = 3, UInt64 = 4,
        Int8 = 5, Int16 = 6, Int32 = 7, Int64 = 8, Float = 9, Double = 10,
        ByteArray16 = 11, ByteBlob = 12, Sid = 13, SecurityDescriptor = 14,
        TokenInformation = 15, TokenAccessInformation = 16, UnicodeString = 17,
        ByteArray6 = 18, V4AddressMask = 0x100, V6AddressMask = 0x101, Range = 0x102
    }

    public enum MatchType : int
    {
        Equal = 0, Greater = 1, Less = 2, GreaterOrEqual = 3, LessOrEqual = 4,
        Range = 5, FlagsAllSet = 6, FlagsAnySet = 7, FlagsNoneSet = 8,
        EqualCaseInsensitive = 9, NotEqual = 10, Prefix = 11, NotPrefix = 12
    }

    // Tous les champs IntPtr sont des pointeurs natifs, y compris les chaînes UTF-16.
    [StructLayout(LayoutKind.Sequential)]
    public struct DisplayData { public IntPtr Name; public IntPtr Description; }
    [StructLayout(LayoutKind.Sequential)]
    public struct ByteBlob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)]
    public struct Session
    {
        public Guid SessionKey; public DisplayData DisplayData; public uint Flags;
        public uint TxnWaitTimeoutInMSec; public uint ProcessId; public IntPtr Sid;
        public IntPtr Username; public int KernelMode;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct Provider
    {
        public Guid ProviderKey; public DisplayData DisplayData; public uint Flags;
        public ByteBlob ProviderData; public IntPtr ServiceName;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct Sublayer
    {
        public Guid SublayerKey; public DisplayData DisplayData; public uint Flags;
        public IntPtr ProviderKey; public ByteBlob ProviderData; public ushort Weight;
    }
    // FWP_UINT64, FWP_INT64 et FWP_DOUBLE sont des pointeurs, et non des valeurs inline.
    // L'union de ConditionValue admet également les pointeurs de masque et de plage.
    [StructLayout(LayoutKind.Explicit)]
    public struct ValueUnion
    {
        [FieldOffset(0)] public byte UInt8;
        [FieldOffset(0)] public ushort UInt16;
        [FieldOffset(0)] public uint UInt32;
        [FieldOffset(0)] public sbyte Int8;
        [FieldOffset(0)] public short Int16;
        [FieldOffset(0)] public int Int32;
        [FieldOffset(0)] public float Float;
        [FieldOffset(0)] public IntPtr Pointer;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct Value { public DataType Type; public ValueUnion Data; }
    [StructLayout(LayoutKind.Sequential)]
    public struct ConditionValue { public DataType Type; public ValueUnion Data; }
    [StructLayout(LayoutKind.Sequential)]
    public struct FilterCondition { public Guid FieldKey; public MatchType MatchType; public ConditionValue ConditionValue; }
    [StructLayout(LayoutKind.Sequential)]
    public struct Action { public uint Type; public Guid FilterTypeOrCalloutKey; }
    [StructLayout(LayoutKind.Explicit)]
    public struct FilterContext
    {
        [FieldOffset(0)] public ulong RawContext;
        [FieldOffset(0)] public Guid ProviderContextKey;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct Filter
    {
        public Guid FilterKey; public DisplayData DisplayData; public uint Flags;
        public IntPtr ProviderKey; public ByteBlob ProviderData; public Guid LayerKey;
        public Guid SublayerKey; public Value Weight; public uint NumFilterConditions;
        public IntPtr FilterConditions; public Action Action; public FilterContext Context;
        public IntPtr Reserved; public ulong FilterId; public Value EffectiveWeight;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct V4AddressAndMask { public uint Address; public uint Mask; }
    // 16 octets réseau suivis d'un préfixe de 0 à 128.
    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct V6AddressAndMask { public fixed byte Address[16]; public byte PrefixLength; }
    [StructLayout(LayoutKind.Sequential)]
    public struct Range { public Value Low; public Value High; }

    private const string Dll = "fwpuclnt.dll";
    // serverName et authIdentity sont facultatifs ; session est NULL ou pointe vers Session.
    [DllImport(Dll, ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern uint FwpmEngineOpen0(string? serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    // securityDescriptor est NULL ou un PSECURITY_DESCRIPTOR valide appartenant à l'appelant.
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmProviderAdd0(IntPtr engineHandle, in Provider provider, IntPtr securityDescriptor);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmProviderGetByKey0(IntPtr engineHandle, in Guid key, out IntPtr provider);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, in Guid key);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, in Sublayer sublayer, IntPtr securityDescriptor);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, in Guid key, out IntPtr sublayer);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, in Guid key);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterAdd0(IntPtr engineHandle, in Filter filter, IntPtr securityDescriptor, out ulong id);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterGetByKey0(IntPtr engineHandle, in Guid key, out IntPtr filter);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterGetById0(IntPtr engineHandle, ulong id, out IntPtr filter);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, in Guid key);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmProviderGetSecurityInfoByKey0(IntPtr handle, in Guid key, uint info, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmSubLayerGetSecurityInfoByKey0(IntPtr handle, in Guid key, uint info, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterGetSecurityInfoByKey0(IntPtr handle, in Guid key, uint info, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport(Dll, ExactSpelling = true)] public static extern void FwpmFreeMemory0(ref IntPtr memory);
}


