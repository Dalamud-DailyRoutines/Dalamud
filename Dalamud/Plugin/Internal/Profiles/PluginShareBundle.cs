using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;
using Dalamud.Logging.Internal;
using Dalamud.Utility;
using Dalamud.Utility.JSON;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 插件分享包（DP2）序列化与解析协议，支持单向兼容解析旧版 DP1 分享码。
/// </summary>
internal sealed class PluginShareBundle
{
    private static readonly ModuleLog Log = ModuleLog.Create<PluginShareBundle>();

    /// <summary>
    /// Gets or sets 分享包名称。
    /// </summary>
    [JsonPropertyName("n")]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 分享包包含的插件条目列表。
    /// </summary>
    [JsonPropertyName("p")]
    public List<BundleEntry> Plugins { get; set; } = [];

    /// <summary>
    /// 将名称与插件条目序列化为 DP2 分享码。
    /// </summary>
    /// <param name="name">分享包名称。</param>
    /// <param name="entries">插件条目集合。</param>
    /// <returns>DP2 分享码字符串。</returns>
    public static string Serialize(string name, IEnumerable<BundleEntry> entries)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var bundle = new PluginShareBundle
        {
            Name = name
        };

        foreach (var entry in entries)
        {
            if (string.IsNullOrWhiteSpace(entry.InternalName))
                continue;

            var trimmedName = entry.InternalName.Trim();
            if (!seen.Add(trimmedName))
                continue;

            bundle.Plugins.Add
            (
                new BundleEntry
                {
                    InternalName = trimmedName,
                    RepoURL = string.IsNullOrWhiteSpace(entry.RepoURL) ?
                                  null :
                                  entry.RepoURL.Trim()
                }
            );
        }

        var json = JsonSerializer.Serialize(bundle, InternalJSONOptions.Compact);
        return PREFIX_V2 + Convert.ToBase64String(Util.CompressString(json));
    }

    /// <summary>
    /// 解析 DP2 或旧版 DP1 分享码。
    /// </summary>
    /// <param name="shareCode">分享码字符串。</param>
    /// <returns>解析后的分享包；无效时返回 <see langword="null"/>。</returns>
    public static PluginShareBundle? Deserialize(string? shareCode)
    {
        if (string.IsNullOrWhiteSpace(shareCode))
            return null;

        var trimmed = shareCode.Trim();
        if (trimmed.Length <= 3)
            return null;

        try
        {
            if (trimmed.StartsWith(PREFIX_V2, StringComparison.Ordinal))
            {
                var json   = Util.DecompressString(Convert.FromBase64String(trimmed[PREFIX_V2.Length..]));
                var bundle = JsonSerializer.Deserialize<PluginShareBundle>(json, InternalJSONOptions.Compact);
                return Normalize(bundle);
            }

            if (trimmed.StartsWith(PREFIX_V1, StringComparison.Ordinal))
            {
                var json   = Util.DecompressString(Convert.FromBase64String(trimmed[PREFIX_V1.Length..]));
                var legacy = JsonSerializer.Deserialize<LegacyBundleV1>(json, InternalJSONOptions.Compact);
                if (legacy?.Plugins == null)
                    return null;

                var bundle = new PluginShareBundle
                {
                    Name = legacy.Name ?? string.Empty
                };

                foreach (var item in legacy.Plugins)
                {
                    if (item == null || string.IsNullOrWhiteSpace(item.InternalName))
                        continue;

                    bundle.Plugins.Add
                    (
                        new BundleEntry
                        {
                            InternalName = item.InternalName.Trim()
                        }
                    );
                }

                return Normalize(bundle);
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Failed to deserialize plugin share bundle");
        }

        return null;
    }

    private static PluginShareBundle? Normalize(PluginShareBundle? bundle)
    {
        if (bundle?.Plugins == null)
            return null;

        var seen       = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var normalized = new List<BundleEntry>(bundle.Plugins.Count);

        foreach (var entry in bundle.Plugins)
        {
            if (entry == null || string.IsNullOrWhiteSpace(entry.InternalName))
                continue;

            var name = entry.InternalName.Trim();
            if (!seen.Add(name))
                continue;

            normalized.Add
            (
                new BundleEntry
                {
                    InternalName = name,
                    RepoURL = string.IsNullOrWhiteSpace(entry.RepoURL) ?
                                  null :
                                  entry.RepoURL.Trim()
                }
            );
        }

        bundle.Name = string.IsNullOrWhiteSpace(bundle.Name) ?
                          "导入的文件夹" :
                          bundle.Name.Trim();
        bundle.Plugins = normalized;
        return bundle;
    }

    /// <summary>
    /// 分享包中的单个插件条目。
    /// </summary>
    public sealed class BundleEntry
    {
        /// <summary>
        /// Gets or sets 插件内部名称。
        /// </summary>
        [JsonPropertyName("n")]
        public string InternalName { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets 可选的推荐来源仓库地址。
        /// </summary>
        [JsonPropertyName("r")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? RepoURL { get; set; }
    }

    private sealed class LegacyBundleV1
    {
        [JsonPropertyName("n")]
        public string? Name { get; init; }

        public List<LegacyPluginV1>? Plugins { get; init; }
    }

    private sealed class LegacyPluginV1
    {
        public string? InternalName { get; set; }
    }

    #region 常量

    private const string PREFIX_V1 = "DP1";
    private const string PREFIX_V2 = "DP2";

    #endregion
}
