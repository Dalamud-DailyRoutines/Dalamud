using System.Collections.Generic;
using System.Numerics;

namespace Dalamud.Interface.Internal.Windows.Settings;

/// <summary>
/// 设置页面抽象基类。
/// </summary>
internal abstract class SettingsPageBase
{
    /// <summary>
    /// Gets 页面标识。
    /// </summary>
    public abstract SettingsPageKind Kind { get; }

    /// <summary>
    /// Gets 页面显示名称。
    /// </summary>
    public abstract string Title { get; }

    /// <summary>
    /// Gets 页面侧栏图标。
    /// </summary>
    public abstract FontAwesomeIcon Icon { get; }

    /// <summary>
    /// Gets 该页面可供全局搜索的设置项列表。
    /// </summary>
    public abstract IReadOnlyList<SettingsSearchEntry> SearchEntries { get; }

    /// <summary>
    /// 页面打开或切换为当前页时调用。
    /// </summary>
    public virtual void OnOpen()
    {
        // ignored
    }

    /// <summary>
    /// 页面关闭或切换离开时调用。
    /// </summary>
    public virtual void OnClose()
    {
        // ignored
    }

    /// <summary>
    /// 绘制页头右侧操作按钮，返回可供标题使用的右边界 X 坐标。
    /// </summary>
    /// <param name="headerStart">页头左上角屏幕坐标。</param>
    /// <param name="rightX">页头右边界屏幕坐标。</param>
    /// <returns>标题可用右边界 X 坐标。</returns>
    public virtual float DrawHeaderActions(Vector2 headerStart, float rightX) => rightX;

    /// <summary>
    /// 绘制页面主体内容。
    /// </summary>
    public abstract void Draw();

    /// <summary>
    /// 绘制页面关联的浮层或弹窗。
    /// </summary>
    public virtual void DrawModals()
    {
        // ignored
    }
}
