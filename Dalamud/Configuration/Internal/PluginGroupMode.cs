namespace Dalamud.Configuration.Internal;

/// <summary>
/// 插件安装器列表的分组展示模式。
/// </summary>
public enum PluginGroupMode
{
    /// <summary>
    /// 不分组平铺展示。
    /// </summary>
    None,

    /// <summary>
    /// 按来源仓库分组展示。
    /// </summary>
    ByRepo,

    /// <summary>
    /// 按自定义文件夹分组展示。
    /// </summary>
    ByFolder
}
