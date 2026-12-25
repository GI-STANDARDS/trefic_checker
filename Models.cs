using System;
using System.Collections.Generic;
using System.Net;
using System.Text.Json.Serialization;

namespace DocterVPN_Window;

/// <summary>
/// Exact JSON shape used by the Anjeel / DocterVPN (NoRoot Firewall fork) filter file.
/// Keep property names identical so files can be imported/exported interchangeably.
/// </summary>
public sealed class FilterFile
{
    [JsonPropertyName("apps")]
    public List<VpnApp> Apps { get; set; } = new();

    [JsonPropertyName("filters")]
    public List<VpnFilter> Filters { get; set; } = new();
}

public sealed class VpnApp
{
    [JsonPropertyName("appName")]
    public string AppName { get; set; }

    [JsonPropertyName("pkgName")]
    public string PkgName { get; set; }
}

public sealed class VpnFilter
{
    [JsonPropertyName("appName")]
    public string AppName { get; set; } = "";

    [JsonPropertyName("isCustom")]
    public bool IsCustom { get; set; }

    [JsonPropertyName("mobile")]
    public string Mobile { get; set; } = "none";

    [JsonPropertyName("pkg1Name")]
    public string Pkg1Name { get; set; } = "";

    [JsonPropertyName("pkg2Name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string Pkg2Name { get; set; }

    [JsonPropertyName("pkg3Name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string Pkg3Name { get; set; }

    [JsonPropertyName("port")]
    public int Port { get; set; } = -1;

    [JsonPropertyName("priority")]
    public int Priority { get; set; }

    [JsonPropertyName("proto")]
    public string Proto { get; set; } = "tcp";

    [JsonPropertyName("server")]
    public string Server { get; set; } = "*";

    [JsonPropertyName("serverStrType")]
    public string ServerStrType { get; set; } = "ip4";

    [JsonPropertyName("wifi")]
    public string Wifi { get; set; } = "none";

    [JsonIgnore]
    public int Order { get; set; }
}

public enum TriState { None, Allow, Deny }

/// <summary>Saved user configuration (mirrors the mobile app's settings + app policies).</summary>
public sealed class VpnSettings
{
    /// <summary>VPN connection label; defaults to DocterVPN[Window].</summary>
    public string BrandName { get; set; } = Program.AppTitle;

    /// <summary>Default outbound policy: deny (block all) by default, like the requested setup.</summary>
    public TriState DefaultPolicy { get; set; } = TriState.Deny;

    /// <summary>Panic switch: ignore every allow rule and block all outbound traffic.</summary>
    public bool BlockAllOverride { get; set; }

    /// <summary>Whether Wi-Fi/mobile rule columns are enforced by interface type on Windows.</summary>
    public bool EnforceInterfaceProfile { get; set; }

    public bool AutoStartOnBoot { get; set; }
    public string Passcode { get; set; } = "";
    public bool LoggingEnabled { get; set; } = true;

    /// <summary>Android package name -> Windows executable paths.</summary>
    public Dictionary<string, List<string>> ProcessMappings { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Windows executable path -> explicit allow/deny/none (Apps tab).</summary>
    public Dictionary<string, TriState> AppPolicies { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Disabled rule labels ("VPN names" / appName groups).</summary>
    public HashSet<string> DisabledNames { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Global Pre-Filters (applied before per-app rules).</summary>
    public List<VpnFilter> PreFilters { get; set; } = new();

    /// <summary>Global Post-Filters (applied after per-app rules).</summary>
    public List<VpnFilter> PostFilters { get; set; } = new();

    public static readonly string[] BrandNames =
    {
        Program.AppTitle,
        Program.BrandDocter,
        Program.BrandAnjeel,
        Program.BrandAnti,
        Program.BrandVpnSession
    };
}

public sealed class AccessLogEntry
{
    public DateTime Time { get; set; }
    public string App { get; set; } = "";
    public string AppPath { get; set; } = "";
    public string Proto { get; set; } = "";
    public string Remote { get; set; } = "";
    public int Port { get; set; }
    public string Action { get; set; } = "BLOCK";
    public string MatchedRule { get; set; } = "Default policy";
}

/// <summary>A rule compiled down to concrete WFP match conditions.</summary>
public sealed class CompiledRule
{
    public string SourceName { get; set; } = "";
    public int Priority { get; set; }
    public int Order { get; set; }
    public string Stage { get; set; } = "Custom"; // Pre / Custom / Post / App
    public TriState Action { get; set; }
    public byte IpProtocol { get; set; }          // 6 TCP, 17 UDP, 0 any
    public int PortLow { get; set; } = -1;
    public int PortHigh { get; set; } = -1;
    public string AppPath { get; set; } = "";     // Windows process path (empty = any)
    public string RemoteSpec { get; set; } = "*"; // *, IPv4, IPv4/mask, IPv4 wildcard, CIDR, IPv6
    public bool IsIpV6 { get; set; }
    public uint V4Low { get; set; }
    public uint V4High { get; set; }
    public uint V4Mask { get; set; }
    public byte[] V6Bytes { get; set; }
    public int V6Prefix { get; set; }
    public int InterfaceType { get; set; }        // 0 any, 6 ethernet, 71 wifi, 243 wwan
    public bool HostResolutionFailed { get; set; }
    public string OriginalServer { get; set; } = "*";
}

public sealed class RuleCompileStats
{
    public int TotalFilters;
    public int EnabledFilters;
    public int CompiledConditions;
    public int UnmappedPackages;
    public int SkippedComplexHosts;
    public int DisabledGroups;
    public string Summary => $"filters {TotalFilters:N0} | enabled {EnabledFilters:N0} | " +
                             $"WFP conditions {CompiledConditions:N0} | " +
                             $"unmapped Android packages {UnmappedPackages:N0} | " +
                             $"skipped host rules {SkippedComplexHosts:N0}";
}
