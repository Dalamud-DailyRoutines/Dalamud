namespace Dalamud.Plugin.Internal.AutoUpdate;

/// <summary>
/// Enum describing how plugins should be auto-updated at startup-.
/// </summary>
internal enum AutoUpdateBehavior
{
    /// <summary>
    /// Plugins should not be updated and the user should not be notified.
    /// </summary>
    None,

    /// <summary>
    /// The user should merely be notified about updates.
    /// </summary>
    OnlyNotify,

    /// <summary>
    /// Legacy option kept only for deserializing old configurations.
    /// </summary>
    [Obsolete("主库概念已移除，反序列化后自动迁移为 UpdateAll。")]
    UpdateMainRepo,

    /// <summary>
    /// All plugins should be updated.
    /// </summary>
    UpdateAll
}
