namespace Dalamud.Configuration.Internal;

/// <summary>
/// 插件仓库配置项。
/// </summary>
internal sealed class PluginRepoSettings
{
    /// <summary>
    /// 仓库地址。
    /// </summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// 用户为仓库设置的名称；未设置时为 <see langword="null"/>，界面直接显示仓库地址。
    /// </summary>
    public string? Name { get; set; }

    /// <summary>
    /// 仓库是否启用。
    /// </summary>
    public bool IsEnabled { get; set; }

    /// <summary>
    /// 浅拷贝当前配置项。
    /// </summary>
    /// <returns>当前对象的浅拷贝。</returns>
    public PluginRepoSettings Clone() => (PluginRepoSettings)this.MemberwiseClone();
}
