using Dalamud.Bindings.ImGui;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件安装器统一剪贴板复制辅助方法。
/// </summary>
internal static class InstallerClipboard
{
    /// <summary>
    /// 复制文本到剪贴板并发送统一通知。
    /// </summary>
    /// <param name="text">要复制的文本。</param>
    /// <param name="label">通知中展示的内容名称（如“内部名”、“仓库链接”）。</param>
    public static void Copy(string? text, string label)
    {
        if (string.IsNullOrEmpty(text))
            return;

        ImGui.SetClipboardText(text);
        Service<NotificationManager>.GetNullable()?.AddNotification($"已复制{label}到剪贴板", "已复制", NotificationType.Success);
    }
}
