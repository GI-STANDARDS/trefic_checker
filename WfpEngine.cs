using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace DocterVPN_Window;

/// <summary>
/// Windows Filtering Platform (WFP) backend for DocterVPN[Window].
/// Uses a dynamic WFP session so all filters are removed automatically when
/// the app stops or crashes. Rules are installed in first-match-wins order by
/// assigning strictly decreasing weights inside our own sublayer.
/// </summary>
public sealed class WfpEngine : IDisposable
{
    private const uint ERROR_SUCCESS = 0;
    private const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
    private const uint FWPM_FILTER_FLAG_NONE = 0;

    private static readonly Guid ProviderKey = new("5b7c2d31-9a6f-4b1e-8d42-1f3a7c9e0d11");
    private static readonly Guid SubLayerKey = new("9e1a4b72-6c8d-4f35-a0e7-2b5c8d1f4a22");

    private static readonly Guid LayerConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid LayerConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    private static readonly Guid CondAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid CondIpProtocol = new("3971ef2b-623e-4f9a-8c1b-6e79b806b9a7");
    private static readonly Guid CondRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid CondRemoteAddrV4 = new("1febb610-3bcc-45e1-bc36-2e067e2cb186");
    private static readonly Guid CondRemoteAddrV6 = new("246e1d8c-8bee-4018-9b98-31d4582f3361");
    private static readonly Guid CondInterfaceType = new("daf8cd14-e09e-4c93-a5ae-c5c13b73ffca");
    private static readonly Guid CondFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");

    private const uint FwpUint8 = 1;
    private const uint FwpUint16 = 2;
    private const uint FwpUint32 = 3;
    private const uint FwpByteArray16Type = 11;
    private const uint FwpByteBlobType = 12;
    private const uint FwpV4AddrMask = 256;
    private const uint FwpV6AddrMask = 257;
    private const uint FwpRangeType = 258;

    private const int FwpMatchEqual = 0;
    private const int FwpMatchRange = 5;

    private const uint FwpActionBlock = 0x00000001 | 0x00001000;
    private const uint FwpActionPermit = 0x00000002 | 0x00001000;
    private const uint FwpConditionFlagIsLoopback = 0x00000001;

    private const int MaxInstalledConditions = 100000;
    private const ulong WeightTop = 1UL << 60;

    private static readonly Guid SessionKeyGuid = new("7d3f9a21-4c58-4e6b-b2d1-9f0a5c8e3b47");

    private IntPtr _engine = IntPtr.Zero;
    private IntPtr _eventHandle = IntPtr.Zero;
    private readonly Dictionary<string, IntPtr> _appIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<ulong, string> _filterLabels = new();
    private readonly object _callbackLock = new();
    private NetEventCallback _callback; // keep delegate alive
    private bool _disposed;

    public bool IsRunning => _engine != IntPtr.Zero;
    public int InstalledFilters { get; private set; }
    public bool EventsSubscribed { get; private set; }
    public string LastError { get; private set; } = "";
    public bool Truncated { get; private set; }

    public event Action<AccessLogEntry> NetEvent;

    // -------------------- native structures --------------------

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmDisplayData0
    {
        public IntPtr Name;
        public IntPtr Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpByteBlob
    {
        public uint Size;
        public IntPtr Data;
    }

    // FWP_VALUE0 = { FWP_DATA_TYPE type; union value; } -> 16 bytes on x64.
    // The union holds small ints inline, but UINT64/pointers/blob types are POINTERS.
    // We store the raw 8-byte union slot in Value: inline integer for uint8/16/32,
    // or a pointer for uint64/blob/array16/v6mask/range types.
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpValue0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public IntPtr Value;
    }

    // FWP_CONDITION_VALUE0 = { FWP_DATA_TYPE type; union value; } -> 16 bytes on x64.
    // Same union rule as FWP_VALUE0 (NOT a nested FWP_VALUE0).
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpConditionValue0
    {
        public uint Type;
        public IntPtr Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpRange0
    {
        public FwpValue0 ValueLow;
        public FwpValue0 ValueHigh;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpV4AddrAndMask
    {
        public uint Addr;
        public uint Mask;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpV6AddrAndMask
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] Addr;
        public byte PrefixLength;
    }

    [StructLayout(LayoutKind.Explicit, Size = 20)]
    private struct FwpmAction0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(4)] public Guid FilterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilterCondition0
    {
        public Guid FieldKey;
        public int MatchType;
        public FwpConditionValue0 ConditionValue;
    }

    // Native FWPM_FILTER0 has a 16-byte union here: { UINT64 rawContext; GUID providerContextKey; }
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpmFilterContext0
    {
        [FieldOffset(0)] public ulong RawContext;
        [FieldOffset(0)] public Guid ProviderContextKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilter0
    {
        public Guid FilterKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public Guid LayerKey;
        public Guid SubLayerKey;
        public FwpValue0 Weight;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
        public FwpmAction0 Action;
        public FwpmFilterContext0 Context;
        public IntPtr Reserved;
        public ulong FilterId;
        public FwpValue0 EffectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmProvider0
    {
        public Guid ProviderKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public FwpByteBlob ProviderData;
        public IntPtr ServiceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSubLayer0
    {
        public Guid SubLayerKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public FwpByteBlob ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSession0
    {
        public Guid SessionKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public uint TxnWaitTimeoutInMSec;
        public uint ProcessId;
        public IntPtr Sid;
        public IntPtr Username;
        public int KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmNetEventEnumTemplate0
    {
        public long StartTime;
        public long EndTime;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmNetEventSubscription0
    {
        public IntPtr EnumTemplate;
        public uint Flags;
        public Guid SessionKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NetEventHeader1
    {
        public long TimeStamp;
        public uint Flags;
        public uint IpVersion; // FWP_IP_VERSION: 0=unknown,1=v4,2=v6
        public byte IpProtocol;
        // 3 bytes padding before union at offset 20
        public uint LocalAddrV4;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 12)] public byte[] LocalAddrV6Rest;
        public uint RemoteAddrV4;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 12)] public byte[] RemoteAddrV6Rest;
        public ushort LocalPort;
        public ushort RemotePort;
        public uint ScopeId;
        public FwpByteBlob AppId;
        public IntPtr UserId;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 48)] public byte[] Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ClassifyDrop1
    {
        public ulong FilterId;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void NetEventCallback(IntPtr context, IntPtr netEvent);

    // -------------------- P/Invoke --------------------

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmEngineOpen0", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity,
        ref FwpmSession0 session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmEngineClose0")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmTransactionBegin0")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmTransactionCommit0")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmTransactionAbort0")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmProviderAdd0")]
    private static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FwpmProvider0 provider, IntPtr sd);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmSubLayerAdd0")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSubLayer0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmFilterAdd0")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmFilterDeleteById0")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmGetAppIdFromFileName0", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmFreeMemory0")]
    private static extern void FwpmFreeMemory0(ref IntPtr pointer);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmNetEventSubscribe0")]
    private static extern uint FwpmNetEventSubscribe0(IntPtr engineHandle, ref FwpmNetEventSubscription0 subscription,
        NetEventCallback callback, IntPtr context, out IntPtr eventsHandle);

    [DllImport("fwpuclnt.dll", EntryPoint = "FwpmNetEventUnsubscribe0")]
    private static extern uint FwpmNetEventUnsubscribe0(IntPtr engineHandle, IntPtr eventsHandle);

    // -------------------- lifecycle --------------------

    public void Start(IEnumerable<CompiledRule> rules, bool enableLogging)
    {
        Stop();
        LastError = "";
        Truncated = false;

        var session = new FwpmSession0
        {
            SessionKey = SessionKeyGuid,
            Flags = FWPM_SESSION_FLAG_DYNAMIC,
            TxnWaitTimeoutInMSec = 10000,
            ProcessId = (uint)Environment.ProcessId,
            DisplayData = MakeDisplay(Program.AppTitle + " session")
        };
        // RPC_C_AUTHN_WINNT = 10 (standard for local WFP engine access)
        uint rc = FwpmEngineOpen0(null, 10, IntPtr.Zero, ref session, out var engine);
        if (rc != ERROR_SUCCESS)
            throw new Win32Exception((int)rc,
                $"FwpmEngineOpen0 failed, error {rc} (0x{rc:X8}). Run as Administrator.");
        _engine = engine;

        var provider = new FwpmProvider0
        {
            ProviderKey = ProviderKey,
            DisplayData = MakeDisplay(Program.AppTitle)
        };
        rc = FwpmProviderAdd0(_engine, ref provider, IntPtr.Zero);
        if (rc != ERROR_SUCCESS) { Stop(); throw new Win32Exception((int)rc, "FwpmProviderAdd0 failed"); }

        var subLayer = new FwpmSubLayer0
        {
            SubLayerKey = SubLayerKey,
            Weight = 15,
            DisplayData = MakeDisplay(Program.AppTitle + " filters")
        };
        rc = FwpmSubLayerAdd0(_engine, ref subLayer, IntPtr.Zero);
        if (rc != ERROR_SUCCESS) { Stop(); throw new Win32Exception((int)rc, "FwpmSubLayerAdd0 failed"); }

        rc = FwpmTransactionBegin0(_engine, 0);
        if (rc != ERROR_SUCCESS) { Stop(); throw new Win32Exception((int)rc, "FwpmTransactionBegin0 failed"); }

        try
        {
            InstalledFilters = 0;
            ulong weight = WeightTop;
            var tempAllocations = new List<IntPtr>();

            // Highest-priority exception: loopback traffic is always permitted.
            AddFilter("Loopback", FwpActionPermit, weight--, LayerConnectV4,
                new[] { Cond(CondFlags, FwpMatchEqual, ConditionUint(FwpUint32, FwpConditionFlagIsLoopback)) });
            AddFilter("Loopback", FwpActionPermit, weight--, LayerConnectV6,
                new[] { Cond(CondFlags, FwpMatchEqual, ConditionUint(FwpUint32, FwpConditionFlagIsLoopback)) });

            // Compile rules into unique conditions in first-match-wins order.
            var seen = new HashSet<string>(StringComparer.Ordinal);
            int installed = 0;
            foreach (var rule in rules)
            {
                if (rule.Action == TriState.None || rule.HostResolutionFailed) continue;
                var targets = TargetLayers(rule);
                foreach (var (layer, useRemote) in targets)
                {
                    string sig = Signature(rule, layer);
                    if (!seen.Add(sig)) continue;
                    if (installed >= MaxInstalledConditions) { Truncated = true; break; }

                    var conditions = BuildConditions(rule, layer, useRemote, tempAllocations);
                    uint action = rule.Action == TriState.Allow ? FwpActionPermit : FwpActionBlock;
                    string label = string.IsNullOrWhiteSpace(rule.SourceName) ? rule.Stage : rule.SourceName;
                    AddFilter(label, action, weight--, layer, conditions);
                    installed++;
                }
                if (Truncated) break;
            }

            // Lowest-priority rule in our sublayer: block everything else (default deny).
            AddFilter("Default deny (Deny any access)", FwpActionBlock, 0, LayerConnectV4, Array.Empty<FwpmFilterCondition0>());
            AddFilter("Default deny (Deny any access)", FwpActionBlock, 0, LayerConnectV6, Array.Empty<FwpmFilterCondition0>());
            InstalledFilters = installed + 4;

            rc = FwpmTransactionCommit0(_engine);
            if (rc != ERROR_SUCCESS) throw new Win32Exception((int)rc, "FwpmTransactionCommit0 failed");
            foreach (var p in tempAllocations) Marshal.FreeHGlobal(p);
            tempAllocations.Clear();
        }
        catch
        {
            FwpmTransactionAbort0(_engine);
            Stop();
            throw;
        }

        EventsSubscribed = false;
        if (enableLogging)
            TrySubscribeEvents();

        // Marker row so the log file proves the engine started even if no
        // traffic events arrive (distinguishes "no events" from "no subscription").
        try
        {
            Directory.CreateDirectory(Program.DataDir);
            File.AppendAllText(Program.LogPath,
                $"# engine started {DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} | filters {InstalledFilters} | events subscribed: {EventsSubscribed}\n");
        }
        catch { }
    }

    public void Stop()
    {
        if (_eventHandle != IntPtr.Zero && _engine != IntPtr.Zero)
        {
            FwpmNetEventUnsubscribe0(_engine, _eventHandle);
            _eventHandle = IntPtr.Zero;
        }
        _callback = null;
        if (_engine != IntPtr.Zero)
        {
            FwpmEngineClose0(_engine);
            _engine = IntPtr.Zero;
        }
        foreach (var kv in _appIds.ToArray())
        {
            IntPtr appIdPtr = kv.Value;
            FwpmFreeMemory0(ref appIdPtr);
        }
        _appIds.Clear();
        _filterLabels.Clear();
        InstalledFilters = 0;
    }

    // -------------------- filter construction --------------------

    private static IEnumerable<(Guid Layer, bool UseRemote)> TargetLayers(CompiledRule r)
    {
        if (r.IsIpV6)
        {
            if (r.V6Bytes != null) yield return (LayerConnectV6, true);
            yield break;
        }
        yield return (LayerConnectV4, r.RemoteSpec != "*" || r.V4Mask != 0);
        if (r.RemoteSpec == "*") yield return (LayerConnectV6, false);
    }

    private static string Signature(CompiledRule r, Guid layer)
    {
        return string.Join('|',
            r.Action, r.IpProtocol, r.PortLow, r.PortHigh, r.AppPath, r.InterfaceType,
            r.RemoteSpec, r.V4Low, r.V4High, r.V4Mask,
            r.V6Bytes == null ? "" : Convert.ToHexString(r.V6Bytes), r.V6Prefix, r.IsIpV6, layer);
    }

    private FwpmFilterCondition0[] BuildConditions(CompiledRule r, Guid layer, bool useRemote, List<IntPtr> allocations)
    {
        var list = new List<FwpmFilterCondition0>();

        // App path (mapped Windows executable)
        if (!string.IsNullOrWhiteSpace(r.AppPath))
        {
            IntPtr blob = GetAppId(r.AppPath);
            if (blob != IntPtr.Zero)
                list.Add(Cond(CondAppId, FwpMatchEqual, ConditionPtr(FwpByteBlobType, blob)));
        }

        // Protocol
        if (r.IpProtocol != 0)
            list.Add(Cond(CondIpProtocol, FwpMatchEqual, ConditionUint(FwpUint8, r.IpProtocol)));

        // Remote port
        if (r.PortLow >= 0)
        {
            if (r.PortLow == r.PortHigh)
                list.Add(Cond(CondRemotePort, FwpMatchEqual, ConditionUint(FwpUint16, (uint)r.PortLow)));
            else
                list.Add(Cond(CondRemotePort, FwpMatchRange, ConditionRange(FwpUint16, (uint)r.PortLow, (uint)r.PortHigh, allocations)));
        }

        // Remote address
        if (useRemote && r.RemoteSpec != "*")
        {
            if (layer == LayerConnectV4)
            {
                var range = ConditionRange(FwpUint32, r.V4Low, r.V4High, allocations);
                list.Add(Cond(CondRemoteAddrV4, FwpMatchRange, range));
            }
            else if (r.V6Bytes != null && r.V6Bytes.Length == 16)
            {
                if (r.V6Prefix >= 128)
                {
                    IntPtr p = AllocStruct(new FwpV6AddrAndMask { Addr = r.V6Bytes, PrefixLength = 128 }, allocations);
                    list.Add(Cond(CondRemoteAddrV6, FwpMatchEqual, ConditionPtr(FwpByteArray16Type, p)));
                }
                else
                {
                    IntPtr p = AllocStruct(new FwpV6AddrAndMask { Addr = r.V6Bytes, PrefixLength = (byte)r.V6Prefix }, allocations);
                    list.Add(Cond(CondRemoteAddrV6, FwpMatchEqual, ConditionPtr(FwpV6AddrMask, p)));
                }
            }
        }

        // Interface type (Wi-Fi / Mobile profile mapping)
        if (r.InterfaceType != 0)
            list.Add(Cond(CondInterfaceType, FwpMatchEqual, ConditionUint(FwpUint32, (uint)r.InterfaceType)));

        return list.ToArray();
    }

    private IntPtr GetAppId(string path)
    {
        if (_appIds.TryGetValue(path, out var existing)) return existing;
        uint rc = FwpmGetAppIdFromFileName0(path, out var blob);
        if (rc == ERROR_SUCCESS)
        {
            _appIds[path] = blob;
            return blob;
        }
        return IntPtr.Zero;
    }

    private void AddFilter(string label, uint action, ulong weight, Guid layer, FwpmFilterCondition0[] conditions)
    {
        IntPtr condArray = IntPtr.Zero;
        if (conditions.Length > 0)
        {
            int size = Marshal.SizeOf<FwpmFilterCondition0>();
            condArray = Marshal.AllocHGlobal(size * conditions.Length);
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], condArray + i * size, false);
        }
        // FWP_UINT64 is stored as a POINTER to UINT64 in the FWP_VALUE0 union.
        IntPtr weightPtr = Marshal.AllocHGlobal(sizeof(ulong));
        Marshal.WriteInt64(weightPtr, unchecked((long)weight));
        try
        {
            var filter = new FwpmFilter0
            {
                DisplayData = MakeDisplay(label),
                LayerKey = layer,
                SubLayerKey = SubLayerKey,
                Weight = new FwpValue0 { Type = 4 /* FWP_UINT64 */, Value = weightPtr },
                NumFilterConditions = (uint)conditions.Length,
                FilterCondition = condArray,
                Action = new FwpmAction0 { Type = action }
            };
            uint rc = FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out ulong id);
            if (rc != ERROR_SUCCESS)
                throw new Win32Exception((int)rc, $"FwpmFilterAdd0 failed (0x{rc:X8}): " + label);
            lock (_callbackLock) _filterLabels[id] = label;
        }
        finally
        {
            Marshal.FreeHGlobal(weightPtr);
            if (condArray != IntPtr.Zero) Marshal.FreeHGlobal(condArray);
        }
    }

    private static IntPtr AllocStruct<T>(T value, List<IntPtr> allocations = null)
    {
        IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        Marshal.StructureToPtr(value, p, false);
        allocations?.Add(p);
        return p;
    }

    private static FwpmDisplayData0 MakeDisplay(string name)
    {
        return new FwpmDisplayData0 { Name = Marshal.StringToHGlobalUni(name) };
    }

    private static FwpmFilterCondition0 Cond(Guid key, int match, FwpConditionValue0 value)
    {
        return new FwpmFilterCondition0 { FieldKey = key, MatchType = match, ConditionValue = value };
    }

    private static FwpConditionValue0 ConditionUint(uint type, uint value)
    {
        return new FwpConditionValue0
        {
            Type = type,
            Value = (IntPtr)(long)value // small ints are stored inline in the union
        };
    }

    private static FwpConditionValue0 ConditionPtr(uint type, IntPtr ptr)
    {
        return new FwpConditionValue0
        {
            Type = type,
            Value = ptr
        };
    }

    private static FwpConditionValue0 ConditionRange(uint elementType, uint low, uint high, List<IntPtr> allocations = null)
    {
        var range = new FwpRange0
        {
            ValueLow = new FwpValue0 { Type = elementType, Value = (IntPtr)(long)low },
            ValueHigh = new FwpValue0 { Type = elementType, Value = (IntPtr)(long)high }
        };
        return ConditionPtr(FwpRangeType, AllocStruct(range, allocations));
    }

    // -------------------- net events --------------------

    private void TrySubscribeEvents()
    {
        try
        {
            var sub = new FwpmNetEventSubscription0 { SessionKey = SessionKeyGuid };
            _callback = OnNetEvent;
            uint rc = FwpmNetEventSubscribe0(_engine, ref sub, _callback, IntPtr.Zero, out _eventHandle);
            if (rc == ERROR_SUCCESS)
            {
                EventsSubscribed = true;
            }
            else
            {
                _eventHandle = IntPtr.Zero;
                LastError = $"FwpmNetEventSubscribe0 failed (0x{rc:X8})";
            }
        }
        catch (Exception ex)
        {
            _eventHandle = IntPtr.Zero;
            LastError = "net event subscribe error: " + ex.Message;
        }
    }

    // FWPM_NET_EVENT1 (what Win10/11 actually delivers via FwpmNetEventSubscribe0):
    //   header is FWPM_NET_EVENT_HEADER1 = 144 bytes:
    //     0   FILETIME  timeStamp
    //     8   UINT32    flags
    //    12   UINT32    ipVersion      (0=IPv4, 1=IPv6)
    //    16   UINT8     ipProtocol
    //    20   union     localAddr      (4B v4 / 16B v6)
    //    36   union     remoteAddr     (4B v4 / 16B v6)
    //    52   UINT16    localPort
    //    54   UINT16    remotePort
    //    56   UINT32    scopeId
    //    64   FWP_BYTE_BLOB appId     (size@64, data ptr@72)
    //    80   SID*      userId
    //    88   L2/ethernet union (~56 bytes)
    //   144   UINT32    type           (0-2 IKEEXT, 3=CLASSIFY_DROP, 4/5=IPSEC drops)
    //   152   void*     event payload  (CLASSIFY_DROP1 starts with UINT64 filterId)
    private long _rawEventCount;
    private int _lastEventType = -1;
    public long RawEventCount => Interlocked.Read(ref _rawEventCount);
    public int LastEventType => _lastEventType;

    private void OnNetEvent(IntPtr context, IntPtr netEventPtr)
    {
        Interlocked.Increment(ref _rawEventCount);
        try
        {
            if (netEventPtr == IntPtr.Zero) return;
            int type = Marshal.ReadInt32(netEventPtr, 144);
            _lastEventType = type;

            // Only drop events exist in this API (no allow events). 0-2 are
            // IKEEXT/IPsec negotiation failures, not connection requests.
            bool drop = type == 3 || type == 4 || type == 5;
            if (!drop) return;

            long ts = Marshal.ReadInt64(netEventPtr, 0);
            uint ipVer = (uint)Marshal.ReadInt32(netEventPtr, 12);
            byte proto = Marshal.ReadByte(netEventPtr, 16);
            int remotePort = Marshal.ReadInt16(netEventPtr, 54) & 0xFFFF;

            string remote;
            if (ipVer == 0) // FWP_IP_VERSION_V4
            {
                var b = new byte[4];
                for (int i = 0; i < 4; i++) b[i] = Marshal.ReadByte(netEventPtr, 36 + i);
                remote = new System.Net.IPAddress(b).ToString();
            }
            else if (ipVer == 1) // FWP_IP_VERSION_V6
            {
                var b = new byte[16];
                for (int i = 0; i < 16; i++) b[i] = Marshal.ReadByte(netEventPtr, 36 + i);
                remote = new System.Net.IPAddress(b).ToString();
            }
            else remote = "?";

            // appId blob -> UTF-16LE exe path (WFP app IDs are the file path blob)
            string app = "System", appPath = "";
            uint appIdSize = (uint)Marshal.ReadInt32(netEventPtr, 64);
            IntPtr appIdData = Marshal.ReadIntPtr(netEventPtr, 72);
            if (appIdData != IntPtr.Zero && appIdSize >= 4)
            {
                var sb = new StringBuilder((int)(appIdSize / 2));
                for (int i = 0; i < appIdSize / 2; i++)
                {
                    char c = (char)Marshal.ReadInt16(appIdData, i * 2);
                    if (c == '\0') break;
                    sb.Append(c);
                }
                appPath = sb.ToString().Trim();
                if (appPath.Length > 0)
                {
                    try { app = Path.GetFileName(appPath); } catch { app = appPath; }
                    if (string.IsNullOrEmpty(app)) app = "System";
                }
            }

            string matched = "Default policy";
            {
                IntPtr payload = Marshal.ReadIntPtr(netEventPtr, 152);
                if (payload != IntPtr.Zero)
                {
                    ulong fid = (ulong)Marshal.ReadInt64(payload);
                    lock (_callbackLock)
                        if (_filterLabels.TryGetValue(fid, out var lbl)) matched = lbl;
                }
            }

            var entry = new AccessLogEntry
            {
                Time = DateTime.FromFileTime(ts),
                App = app,
                AppPath = appPath,
                Proto = proto == 6 ? "tcp" : proto == 17 ? "udp" : proto.ToString(),
                Remote = remote,
                Port = remotePort,
                Action = "Denied",
                MatchedRule = matched
            };
            NetEvent?.Invoke(entry);
        }
        catch { /* never throw from a native callback */ }
    }

    public void Dispose() => Stop();
}
