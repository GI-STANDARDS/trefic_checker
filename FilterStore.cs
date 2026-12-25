using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DocterVPN_Window;

/// <summary>
/// Loads the Anjeel/DocterVPN filter JSON, maintains user overrides, and compiles
/// the mobile ruleset into ordered Windows WFP match conditions.
/// </summary>
public sealed class FilterStore
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly string _assetPath;
    public FilterFile Base { get; private set; } = new();
    public VpnSettings Settings { get; private set; } = new();
    public List<CompiledRule> Compiled { get; private set; } = new();
    public RuleCompileStats Stats { get; private set; } = new();
    public string LoadedFrom { get; private set; } = "";

    public FilterStore(string assetPath)
    {
        _assetPath = assetPath;
        Directory.CreateDirectory(Program.DataDir);
        LoadSettings();
        LoadBase();
        Recompile();
    }

    // -------------------- persistence --------------------

    public void LoadSettings()
    {
        try
        {
            if (File.Exists(Program.SettingsPath))
                Settings = JsonSerializer.Deserialize<VpnSettings>(File.ReadAllText(Program.SettingsPath), JsonOpts)
                           ?? new VpnSettings();
        }
        catch { Settings = new VpnSettings(); }
        Settings.DefaultPolicy = TriState.Deny; // default-deny is mandatory for this build
    }

    public void SaveSettings()
    {
        try
        {
            Directory.CreateDirectory(Program.DataDir);
            File.WriteAllText(Program.SettingsPath, JsonSerializer.Serialize(Settings, JsonOpts));
        }
        catch (Exception ex) { Console.Error.WriteLine("settings save: " + ex.Message); }
    }

    private void LoadBase()
    {
        string userPath = Program.UserFiltersPath;
        string path = File.Exists(userPath) ? userPath : _assetPath;
        try
        {
            Base = JsonSerializer.Deserialize<FilterFile>(File.ReadAllText(path), JsonOpts) ?? new FilterFile();
            LoadedFrom = path;
            if (Base.Apps.Count == 0)
                Base.Apps.Add(new VpnApp { AppName = "System", PkgName = "nonpkg.noname" });
        }
        catch
        {
            Base = new FilterFile();
            LoadedFrom = _assetPath;
        }
        for (int i = 0; i < Base.Filters.Count; i++) Base.Filters[i].Order = i;
    }

    /// <summary>Replace the active filter file with an imported Anjeel-compatible JSON.</summary>
    public void ImportFilters(string path)
    {
        var parsed = JsonSerializer.Deserialize<FilterFile>(File.ReadAllText(path), JsonOpts)
                     ?? throw new InvalidDataException("JSON has no filters");
        if (parsed.Filters == null) parsed.Filters = new List<VpnFilter>();
        if (parsed.Apps == null || parsed.Apps.Count == 0)
            parsed.Apps.Add(new VpnApp { AppName = "System", PkgName = "nonpkg.noname" });
        for (int i = 0; i < parsed.Filters.Count; i++) parsed.Filters[i].Order = i;
        Base = parsed;
        LoadedFrom = path;
        File.Copy(path, Program.UserFiltersPath, true);
        Recompile();
    }

    /// <summary>Export current filters in the exact Anjeel/DocterVPN JSON shape.</summary>
    public void ExportFilters(string path)
    {
        var all = new List<VpnFilter>(Base.Filters.Count + Settings.PreFilters.Count + Settings.PostFilters.Count);
        foreach (var f in Settings.PreFilters) all.Add(CloneWithStage(f, "PRE"));
        all.AddRange(Base.Filters);
        foreach (var f in Settings.PostFilters) all.Add(CloneWithStage(f, "POST"));
        var outFile = new FilterFile { Apps = Base.Apps, Filters = all };
        File.WriteAllText(path, JsonSerializer.Serialize(outFile, JsonOpts));
    }

    private static VpnFilter CloneWithStage(VpnFilter f, string stage)
    {
        var c = new VpnFilter
        {
            AppName = string.IsNullOrWhiteSpace(f.AppName) ? stage + "-FILTER" : f.AppName,
            IsCustom = true,
            Mobile = f.Mobile,
            Pkg1Name = f.Pkg1Name,
            Pkg2Name = f.Pkg2Name,
            Pkg3Name = f.Pkg3Name,
            Port = f.Port,
            Priority = f.Priority,
            Proto = f.Proto,
            Server = f.Server,
            ServerStrType = f.ServerStrType,
            Wifi = f.Wifi
        };
        return c;
    }

    public void ResetBaseFilters()
    {
        if (File.Exists(Program.UserFiltersPath)) File.Delete(Program.UserFiltersPath);
        LoadBase();
        Recompile();
    }

    // -------------------- names / groups --------------------

    public List<(string Name, int Count)> GetVpnNames()
    {
        return Base.Filters
            .GroupBy(f => string.IsNullOrWhiteSpace(f.AppName) ? "(unnamed)" : f.AppName, StringComparer.OrdinalIgnoreCase)
            .Select(g => (g.Key, g.Count()))
            .OrderByDescending(x => x.Item2)
            .ThenBy(x => x.Item1, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public List<string> GetPackages()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in Base.Filters)
            foreach (var p in SplitPackages(f.Pkg1Name, f.Pkg2Name, f.Pkg3Name))
                set.Add(p);
        return set.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static IEnumerable<string> SplitPackages(params string[] fields)
    {
        foreach (var field in fields)
        {
            if (string.IsNullOrWhiteSpace(field)) continue;
            foreach (var part in field.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var s = part.Trim();
                if (s.Length > 0 && s != "nonpkg.noname") yield return s;
            }
        }
    }

    // -------------------- compilation --------------------

    public void Recompile()
    {
        var stats = new RuleCompileStats { TotalFilters = Base.Filters.Count };
        var result = new List<CompiledRule>();
        var dnsCache = new Dictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);

        if (Settings.BlockAllOverride)
        {
            Stats = stats;
            Compiled = result;
            return;
        }

        // Stage 1: global Pre-Filters
        int order = -100000;
        foreach (var f in Settings.PreFilters.OrderBy(x => x.Priority))
        {
            stats.EnabledFilters++;
            Expand(f, "Pre", null, dnsCache, result, stats, ref order);
        }

        // Stage 2a: Windows Apps-tab explicit policies (win over Android JSON rules)
        foreach (var kv in Settings.AppPolicies.OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (kv.Value == TriState.None) continue;
            stats.EnabledFilters++;
            result.Add(new CompiledRule
            {
                SourceName = "App policy: " + Path.GetFileName(kv.Key),
                Stage = "App",
                Priority = -1,
                Order = order++,
                Action = kv.Value,
                AppPath = kv.Key,
                RemoteSpec = "*"
            });
            stats.CompiledConditions++;
        }

        // Stage 2b: per-app / custom filters from the Anjeel JSON
        var sorted = Base.Filters.OrderBy(f => f.Priority).ThenBy(f => f.Order).ToList();
        foreach (var f in sorted)
        {
            string label = string.IsNullOrWhiteSpace(f.AppName) ? "(unnamed)" : f.AppName;
            if (Settings.DisabledNames.Contains(label)) { stats.DisabledGroups++; continue; }
            stats.EnabledFilters++;
            Expand(f, f.IsCustom ? "Custom" : "App", null, dnsCache, result, stats, ref order);
        }

        // Stage 3: global Post-Filters
        foreach (var f in Settings.PostFilters.OrderBy(x => x.Priority))
        {
            stats.EnabledFilters++;
            Expand(f, "Post", null, dnsCache, result, stats, ref order);
        }

        Stats = stats;
        Compiled = result;
    }

    private void Expand(VpnFilter f, string stage, string forcedAppPath,
        Dictionary<string, IPAddress[]> dnsCache, List<CompiledRule> outList, RuleCompileStats stats, ref int order)
    {
        byte proto = ParseProto(f.Proto);
        (int portLow, int portHigh) = ParsePort(f.Port);

        // Resolve Android package names to Windows executables.
        var appPaths = new List<string>();
        if (!string.IsNullOrWhiteSpace(forcedAppPath)) appPaths.Add(forcedAppPath);
        else
        {
            var pkgs = SplitPackages(f.Pkg1Name, f.Pkg2Name, f.Pkg3Name).Distinct(StringComparer.OrdinalIgnoreCase);
            bool anyMapped = false;
            foreach (var pkg in pkgs)
                if (Settings.ProcessMappings.TryGetValue(pkg, out var paths) && paths != null)
                    foreach (var p in paths.Where(File.Exists)) { appPaths.Add(p); anyMapped = true; }
            if (pkgs.Any() && !anyMapped) stats.UnmappedPackages++;
            // Global rules (no package) stay process-agnostic.
        }

        // Expand Wi-Fi / Mobile policy to Windows interface types when requested.
        var ifTypes = ResolveInterfaceTypes(f, stats);

        var remotes = ParseRemotes(f.Server, f.ServerStrType, dnsCache, stats);
        bool hasRemote = remotes.Count > 0;

        foreach (var iface in ifTypes)
        foreach (var appPath in appPaths.Count > 0 ? appPaths : new List<string> { "" })
        foreach (var remote in hasRemote ? remotes : new List<RemoteSpec> { new RemoteSpec() })
        {
            var c = new CompiledRule
            {
                SourceName = f.AppName,
                Stage = stage,
                Priority = f.Priority,
                Order = order++,
                Action = ParseTri(f.Wifi, f.Mobile),
                IpProtocol = proto,
                PortLow = portLow,
                PortHigh = portHigh,
                AppPath = appPath,
                InterfaceType = iface,
                V4Low = remote.V4Low,
                V4High = remote.V4High,
                V4Mask = remote.V4Mask,
                V6Bytes = remote.V6Bytes,
                V6Prefix = remote.V6Prefix,
                IsIpV6 = remote.IsV6,
                HostResolutionFailed = remote.Failed,
                OriginalServer = string.IsNullOrWhiteSpace(f.Server) ? "*" : f.Server
            };
            c.RemoteSpec = remote.Label;
            outList.Add(c);
            stats.CompiledConditions++;
        }
    }

    private List<int> ResolveInterfaceTypes(VpnFilter f, RuleCompileStats stats)
    {
        if (!Settings.EnforceInterfaceProfile) return new List<int> { 0 };
        var set = new SortedSet<int>();
        // Wi-Fi column -> Ethernet (6) + IEEE 802.11 (71); Mobile column -> WWAN (243)
        if (IsActive(f.Wifi)) { set.Add(6); set.Add(71); }
        if (IsActive(f.Mobile)) set.Add(243);
        if (set.Count == 0) { stats.SkippedComplexHosts++; return new List<int> { 0 }; }
        return set.ToList();
    }

    private static bool IsActive(string s) =>
        string.Equals(s, "allow", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(s, "deny", StringComparison.OrdinalIgnoreCase);

    private static TriState ParseTri(string wifi, string mobile)
    {
        // Prefer the Wi-Fi column (primary Windows adapter); fall back to mobile.
        var s = IsActive(wifi) ? wifi : mobile;
        if (string.Equals(s, "allow", StringComparison.OrdinalIgnoreCase)) return TriState.Allow;
        if (string.Equals(s, "deny", StringComparison.OrdinalIgnoreCase)) return TriState.Deny;
        return TriState.None;
    }

    private static byte ParseProto(string p)
    {
        if (string.Equals(p, "tcp", StringComparison.OrdinalIgnoreCase)) return 6;
        if (string.Equals(p, "udp", StringComparison.OrdinalIgnoreCase)) return 17;
        return 0;
    }

    private static (int, int) ParsePort(int port)
    {
        if (port <= 0 || port > 65535) return (-1, -1);
        return (port, port);
    }

    private sealed class RemoteSpec
    {
        public string Label = "*";
        public uint V4Low, V4High, V4Mask;
        public byte[] V6Bytes;
        public int V6Prefix;
        public bool IsV6, Failed;
    }

    private static List<RemoteSpec> ParseRemotes(string server, string serverType,
        Dictionary<string, IPAddress[]> dnsCache, RuleCompileStats stats)
    {
        var list = new List<RemoteSpec>();
        string s = (server ?? "").Trim();
        if (s.Length == 0 || s == "*" || s == "*.*" || s == "0.0.0.0/0" || s == "::/0")
            return list; // wildcard = no remote condition

        // The Anjeel file contains injected mega-strings with commas, paths and JSON.
        if (s.Length > 253 || s.Contains(',') || s.Contains('/') && s.Contains(' ') || s.Contains('{'))
        {
            stats.SkippedComplexHosts++;
            return list;
        }

        // CIDR IPv4 / IPv6
        if (s.Contains('/'))
        {
            var parts = s.Split('/');
            if (IPAddress.TryParse(parts[0], out var ip) && int.TryParse(parts[1], out int prefix))
            {
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && prefix is >= 0 and <= 32)
                {
                    uint addr = IpToUInt32(ip);
                    uint mask = prefix == 0 ? 0 : (0xFFFFFFFFu >> (32 - prefix));
                    list.Add(new RemoteSpec { Label = s, V4Low = addr & mask, V4High = addr | ~mask, V4Mask = mask });
                    return list;
                }
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && prefix is >= 0 and <= 128)
                {
                    list.Add(new RemoteSpec { Label = s, V6Bytes = ip.GetAddressBytes(), V6Prefix = prefix, IsV6 = true });
                    return list;
                }
            }
            stats.SkippedComplexHosts++;
            return list;
        }

        // IPv4 wildcard such as 43.132.* or 43.*
        if (s.EndsWith("*") && s.Count(c => c == '.') <= 3 &&
            s.Split('.').Take(s.Split('.').Length - 1).All(part => byte.TryParse(part, out _)))
        {
            var octets = s.Split('.');
            int known = octets.Length - 1;
            uint low = 0, high = 0;
            for (int i = 0; i < known; i++)
            {
                uint b = byte.Parse(octets[i], CultureInfo.InvariantCulture);
                uint shift = (uint)(i * 8);
                low |= b << (int)shift;
                high |= b << (int)shift;
            }
            for (int i = known; i < 4; i++)
            {
                uint shift = (uint)(i * 8);
                high |= 0xFFu << (int)shift;
            }
            list.Add(new RemoteSpec { Label = s, V4Low = low, V4High = high, V4Mask = 0 });
            return list;
        }

        // Exact IPv4 / IPv6
        if (IPAddress.TryParse(s, out var exact))
        {
            if (exact.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                uint v = IpToUInt32(exact);
                list.Add(new RemoteSpec { Label = s, V4Low = v, V4High = v, V4Mask = 0xFFFFFFFFu });
            }
            else
            {
                list.Add(new RemoteSpec { Label = s, V6Bytes = exact.GetAddressBytes(), V6Prefix = 128, IsV6 = true });
            }
            return list;
        }

        // Hostname (serverStrType=host): resolve once and cache.
        if (!string.Equals(serverType, "host", StringComparison.OrdinalIgnoreCase) ||
            s.Any(c => !(char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_')))
        {
            stats.SkippedComplexHosts++;
            return list;
        }

        if (!dnsCache.TryGetValue(s, out var addresses))
        {
            try { addresses = Dns.GetHostAddresses(s); }
            catch { addresses = Array.Empty<IPAddress>(); }
            dnsCache[s] = addresses;
        }
        if (addresses.Length == 0)
        {
            stats.SkippedComplexHosts++;
            list.Add(new RemoteSpec { Label = s, Failed = true });
            return list;
        }
        foreach (var a in addresses)
        {
            if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                uint v = IpToUInt32(a);
                list.Add(new RemoteSpec { Label = s, V4Low = v, V4High = v, V4Mask = 0xFFFFFFFFu });
            }
            else if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                list.Add(new RemoteSpec { Label = s, V6Bytes = a.GetAddressBytes(), V6Prefix = 128, IsV6 = true });
            }
        }
        return list;
    }

    /// <summary>
    /// IPv4 address as WFP expects it in a FWP_UINT32 (network byte order in memory,
    /// i.e. little-endian numeric value on x86/x64).
    /// </summary>
    private static uint IpToUInt32(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return ((uint)b[3] << 24) | ((uint)b[2] << 16) | ((uint)b[1] << 8) | b[0];
    }

    // -------------------- in-memory rule evaluation (Filter Test) --------------------

    public CompiledRule Evaluate(string appPath, byte proto, int port, string remoteIp, int interfaceType)
    {
        IPAddress.TryParse(remoteIp, out var ip);
        uint v4 = ip?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? IpToUInt32(ip) : 0;
        byte[] v6 = ip?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? ip.GetAddressBytes() : null;

        foreach (var r in Compiled)
        {
            if (r.Action == TriState.None || r.HostResolutionFailed) continue;
            if (r.IpProtocol != 0 && r.IpProtocol != proto) continue;
            if (r.PortLow >= 0 && (port < r.PortLow || port > r.PortHigh)) continue;
            if (!string.IsNullOrEmpty(r.AppPath) &&
                !string.Equals(r.AppPath, appPath, StringComparison.OrdinalIgnoreCase)) continue;
            if (r.InterfaceType != 0 && interfaceType != 0 && r.InterfaceType != interfaceType) continue;
            if (r.RemoteSpec != "*")
            {
                if (r.IsIpV6)
                {
                    if (v6 == null || !Ipv6Matches(v6, r.V6Bytes, r.V6Prefix)) continue;
                }
                else
                {
                    if (v4 < r.V4Low || v4 > r.V4High) continue;
                    if (r.V4Mask != 0 && (v4 & r.V4Mask) != (r.V4Low & r.V4Mask)) continue;
                }
            }
            return r;
        }
        return null;
    }

    private static bool Ipv6Matches(byte[] addr, byte[] prefix, int bits)
    {
        int full = bits / 8, rem = bits % 8;
        for (int i = 0; i < full; i++) if (addr[i] != prefix[i]) return false;
        if (rem > 0)
        {
            byte mask = (byte)(0xFF << (8 - rem));
            if ((addr[full] & mask) != (prefix[full] & mask)) return false;
        }
        return true;
    }
}
