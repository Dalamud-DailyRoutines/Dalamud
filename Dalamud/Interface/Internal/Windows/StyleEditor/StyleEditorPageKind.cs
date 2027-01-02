namespace Dalamud.Interface.Internal.Windows.StyleEditor;

/// <summary>
///     样式编辑器侧栏页面标识。
/// </summary>
internal enum StyleEditorPageKind
{
    /// <summary>
    ///     样式方案管理。
    /// </summary>
    Styles,

    /// <summary>
    ///     布局变量。
    /// </summary>
    Variables,

    /// <summary>
    ///     配色方案。
    /// </summary>
    Colors,

    /// <summary>
    ///     毛玻璃效果。
    /// </summary>
    Blur,

    /// <summary>
    ///     角色样式分配。
    /// </summary>
    Characters
}
