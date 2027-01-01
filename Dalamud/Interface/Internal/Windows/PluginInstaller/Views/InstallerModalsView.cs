using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件安装器前端自主确认与提示弹窗视图。
/// </summary>
internal sealed class InstallerModalsView : IDisposable
{
    private readonly string                 ownerWindowName;
    private readonly PluginOperationService operations;

    private bool disposed;

    private bool    resetConfigModalOpen = true;
    private bool    openResetConfigNextFrame;
    private bool    resetConfigExplainTesting;
    private string? resetConfigPluginKey;
    private string  resetConfigPluginName = string.Empty;

    /// <summary>
    /// Initializes a new instance of the <see cref="InstallerModalsView"/> class.
    /// </summary>
    /// <param name="ownerWindowName">宿主窗口 ImGui 名称，用于从游戏画面外弹出模态框时请求焦点。</param>
    /// <param name="operations">插件操作服务。</param>
    public InstallerModalsView(string ownerWindowName, PluginOperationService operations)
    {
        this.ownerWindowName = ownerWindowName;
        this.operations      = operations ?? throw new ArgumentNullException(nameof(operations));
    }

    /// <summary>
    /// 以非阻塞通知提示错误消息。
    /// </summary>
    /// <param name="message">要显示的错误文本。</param>
    public void ShowError(string message)
    {
        if (this.disposed || string.IsNullOrWhiteSpace(message))
            return;

        Service<NotificationManager>.GetNullable()?.AddNotification
        (
            new Notification
            {
                Content = message,
                Title   = "插件安装器",
                Type    = NotificationType.Error
            }
        );
    }

    /// <summary>
    /// 以非阻塞通知提示操作成功。
    /// </summary>
    /// <param name="message">要显示的文本。</param>
    public void ShowSuccess(string message)
    {
        if (this.disposed || string.IsNullOrWhiteSpace(message))
            return;

        Service<NotificationManager>.GetNullable()?.AddNotification
        (
            new Notification
            {
                Content = message,
                Title   = "插件安装器",
                Type    = NotificationType.Success
            }
        );
    }

    /// <summary>
    /// 请求打开“重置插件数据与配置”确认弹窗。
    /// </summary>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <param name="pluginName">插件显示名。</param>
    /// <param name="explainTesting">是否显示测试版说明提示。</param>
    public void ShowResetConfigModal(string pluginKey, string pluginName, bool explainTesting = false)
    {
        if (this.disposed)
            return;

        this.resetConfigPluginKey      = pluginKey;
        this.resetConfigPluginName     = pluginName ?? string.Empty;
        this.resetConfigExplainTesting = explainTesting;
        this.resetConfigModalOpen      = true;
        this.openResetConfigNextFrame  = true;
    }

    /// <summary>
    /// 以非阻塞警告通知提示已退出测试通道。
    /// </summary>
    public void ShowTestingDowngradeWarning()
    {
        if (this.disposed)
            return;

        Service<NotificationManager>.GetNullable()?.AddNotification
        (
            new Notification
            {
                Content = "当前测试版仍会继续使用，直到正式版发布更新。",
                Title   = "测试通道",
                Type    = NotificationType.Warning
            }
        );
    }

    /// <summary>
    /// 绘制所有待显示与当前激活的模态弹窗。
    /// </summary>
    public void Draw()
    {
        if (this.disposed)
            return;

        this.DrawResetConfigModal();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed             = true;
        this.resetConfigPluginKey = null;
    }

    private void DrawResetConfigModal()
    {
        if (this.resetConfigPluginKey == null)
            return;

        if (this.openResetConfigNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(RESET_CONFIG_MODAL_TITLE);
            this.openResetConfigNextFrame = false;
            this.resetConfigModalOpen     = true;
        }

        if (ImGui.BeginPopupModal(RESET_CONFIG_MODAL_TITLE, ref this.resetConfigModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var width = 360f * InstallerTheme.Scale;
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
            ImGui.TextUnformatted($"此操作会删除“{this.resetConfigPluginName}”的全部数据和设置，且无法恢复。");
            if (this.resetConfigExplainTesting)
                ImGui.TextColored(InstallerTheme.Warning, "若只需停用测试版，请在插件详情的“设置”页中关闭“接收测试版”。");
            ImGui.PopTextWrapPos();
            ImGui.Dummy(new Vector2(width, 1f));

            if (InstallerWidgets.ModalFooter("删除数据", ButtonKind.Danger, out var cancelled))
            {
                var pluginKey = this.resetConfigPluginKey;
                this.resetConfigPluginKey = null;
                ImGui.CloseCurrentPopup();

                var result = this.operations.SubmitResetConfig(pluginKey);
                if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                    this.ShowError(result.ErrorMessage);
            }
            else if (cancelled)
            {
                this.resetConfigPluginKey = null;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
        else if (!this.resetConfigModalOpen)
        {
            this.resetConfigPluginKey = null;
        }
    }

    #region 常量

    private const string RESET_CONFIG_MODAL_TITLE = "重置插件数据###InstallerDeletePluginConfigWarning";

    #endregion
}
