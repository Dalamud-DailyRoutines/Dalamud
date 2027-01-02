using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 标识插件来源（仓库地址与内部名称）的组合键。
/// </summary>
internal readonly record struct PluginSourceKey
(
    string RepoURL,
    string InternalName
)
{
    /// <summary>
    /// 忽略 <see cref="RepoURL"/> 大小写、<see cref="InternalName"/> 区分大小写的比较器。
    /// </summary>
    public static IEqualityComparer<PluginSourceKey> Comparer { get; } = new SourceKeyComparer();

    private sealed class SourceKeyComparer : IEqualityComparer<PluginSourceKey>
    {
        public bool Equals(PluginSourceKey x, PluginSourceKey y) =>
            StringComparer.OrdinalIgnoreCase.Equals(x.RepoURL, y.RepoURL) &&
            StringComparer.Ordinal.Equals(x.InternalName, y.InternalName);

        public int GetHashCode(PluginSourceKey obj)
        {
            var hash = new HashCode();
            hash.Add(obj.RepoURL,      StringComparer.OrdinalIgnoreCase);
            hash.Add(obj.InternalName, StringComparer.Ordinal);
            return hash.ToHashCode();
        }
    }
}
