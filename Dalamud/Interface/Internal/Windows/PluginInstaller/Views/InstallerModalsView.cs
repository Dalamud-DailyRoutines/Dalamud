using System.Diagnostics;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Logging.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件安装器前端自主确认与提示弹窗视图。
/// </summary>
internal sealed class InstallerModalsView : IDisposable
{
    private static readonly ModuleLog Log = ModuleLog.Create<InstallerModalsView>();

    private const string RESET_CONFIG_MODAL_TITLE = "重置插件数据###InstallerDeletePluginConfigWarning";
    private const string FEEDBACK_MODAL_TITLE     = "发送反馈###XlInstallerFeedbackModal";

    private readonly string                 ownerWindowName;
    private readonly PluginOperationService operations;

    private bool disposed;

    private bool    resetConfigModalOpen = true;
    private bool    openResetConfigNextFrame;
    private bool    resetConfigExplainTesting;
    private string? resetConfigPluginKey;
    private string  resetConfigPluginName = string.Empty;

    private bool    feedbackModalOpen = true;
    private bool    openFeedbackNextFrame;
    private bool    feedbackIsTesting;
    private bool    feedbackHasUpdate;
    private string  feedbackBody            = string.Empty;
    private string  feedbackContact         = string.Empty;
    private string  feedbackValidationError = string.Empty;
    private string? feedbackPluginKey;
    private string  feedbackPluginName = string.Empty;
    private string? feedbackMessage;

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
                Type    = NotificationType.Error,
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
                Type    = NotificationType.Success,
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
                Content = "当前测试版将继续使用，直到正式版更新",
                Title   = "已退出测试通道",
                Type    = NotificationType.Warning,
            }
        );
    }

    /// <summary>
    /// 请求打开发送反馈弹窗。
    /// </summary>
    /// <param name="pluginKey">目标插件唯一键。</param>
    /// <param name="pluginName">目标插件显示名。</param>
    /// <param name="feedbackMessage">可选的开发者反馈提示信息。</param>
    /// <param name="hasUpdate">当前是否存在可用更新。</param>
    /// <param name="isTesting">是否为测试版。</param>
    public void ShowFeedbackModal
    (
        string  pluginKey,
        string  pluginName,
        string? feedbackMessage,
        bool    hasUpdate,
        bool    isTesting
    )
    {
        if (this.disposed)
            return;

        this.feedbackPluginKey       = pluginKey;
        this.feedbackPluginName      = pluginName ?? string.Empty;
        this.feedbackMessage         = feedbackMessage;
        this.feedbackHasUpdate       = hasUpdate;
        this.feedbackIsTesting       = isTesting;
        this.feedbackValidationError = string.Empty;
        this.feedbackModalOpen       = true;
        this.openFeedbackNextFrame   = true;
    }

    /// <summary>
    /// 绘制所有待显示与当前激活的模态弹窗。
    /// </summary>
    public void Draw()
    {
        if (this.disposed)
            return;

        this.DrawResetConfigModal();
        this.DrawFeedbackModal();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed                = true;
        this.feedbackPluginKey       = null;
        this.feedbackMessage         = null;
        this.feedbackValidationError = string.Empty;
        this.resetConfigPluginKey    = null;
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
            ImGui.TextUnformatted($"将删除 {this.resetConfigPluginName} 的全部数据和设置，无法恢复。");
            if (this.resetConfigExplainTesting)
                ImGui.TextColored(InstallerTheme.Warning, "如果只是想停用测试版，请在菜单中取消“接收测试版”。");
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

    private void DrawFeedbackModal()
    {
        if (this.feedbackPluginKey == null)
            return;

        if (this.openFeedbackNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(FEEDBACK_MODAL_TITLE);
            this.openFeedbackNextFrame   = false;
            this.feedbackModalOpen       = true;
            this.feedbackBody            = string.Empty;
            this.feedbackContact         = Service<DalamudConfiguration>.Get().LastFeedbackContactDetails ?? string.Empty;
            this.feedbackValidationError = string.Empty;
        }

        if (ImGui.BeginPopupModal(FEEDBACK_MODAL_TITLE, ref this.feedbackModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var width = 440f * InstallerTheme.Scale;
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
            ImGui.TextUnformatted($"发送给 {this.feedbackPluginName} 的开发者");

            if (!string.IsNullOrEmpty(this.feedbackMessage))
                ImGui.TextColored(InstallerTheme.TextSecondary, this.feedbackMessage);

            if (this.feedbackHasUpdate)
                ImGui.TextColored(InstallerTheme.Warning, "此插件有新版本，报告问题前请先更新。");

            ImGuiHelpers.ScaledDummy(4f);

            using (InstallerWidgets.PushInputColors())
            {
                ImGui.InputTextMultiline("###FeedbackContent"u8, ref this.feedbackBody, 1000, new Vector2(width, 160f * InstallerTheme.Scale));

                ImGuiHelpers.ScaledDummy(4f);
                ImGui.TextUnformatted("联系方式");
                ImGui.SetNextItemWidth(width);

                using (InstallerWidgets.PushInputStyle())
                {
                    if (ImGui.InputTextWithHint("##feedback_contact", "Discord 用户名或电子邮件", ref this.feedbackContact, 100) &&
                        !string.IsNullOrWhiteSpace(this.feedbackContact))
                    {
                        this.feedbackValidationError = string.Empty;
                    }
                }
            }

            ImGui.TextColored(InstallerTheme.Warning,   "请勿填写游戏内角色名称。");
            ImGui.TextColored(InstallerTheme.TextMuted, "使用 Discord 用户名时，请先加入 Discord 服务器，以便开发者联系。");

            if (InstallerWidgets.Button("##join_discord", "加入 XIVLauncher 与 Dalamud 的 Discord 服务器", ButtonKind.Ghost, FontAwesomeIcon.ArrowUpRightFromSquare))
            {
                try
                {
                    using var process = Process.Start
                    (
                        new ProcessStartInfo("https://goat.place/")
                        {
                            UseShellExecute = true
                        }
                    );
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Could not open Discord invite URL");
                }
            }

            ImGuiHelpers.ScaledDummy(4f);
            ImGui.TextColored
            (
                InstallerTheme.TextMuted,
                "反馈会附带最近一次错误信息，其中可能有包含 Windows 用户名的本地路径。所有插件开发者都能看到反馈内容，请勿填写个人或敏感信息。"
            );

            if (!string.IsNullOrEmpty(this.feedbackValidationError))
                ImGui.TextColored(InstallerTheme.Error, this.feedbackValidationError);
            ImGui.PopTextWrapPos();

            if (InstallerWidgets.ModalFooter("发送反馈", ButtonKind.Primary, out var cancelled))
            {
                if (string.IsNullOrWhiteSpace(this.feedbackContact))
                {
                    this.feedbackValidationError = "请填写联系方式，以便开发者回复";
                }
                else
                {
                    this.operations.SubmitFeedback(this.feedbackPluginKey, this.feedbackIsTesting, this.feedbackBody, this.feedbackContact, true);

                    var config = Service<DalamudConfiguration>.Get();
                    config.LastFeedbackContactDetails = this.feedbackContact;
                    config.QueueSave();

                    this.CloseFeedback();
                }
            }
            else if (cancelled)
            {
                this.CloseFeedback();
            }

            ImGui.EndPopup();
        }
        else if (!this.feedbackModalOpen && !this.openFeedbackNextFrame)
        {
            this.feedbackPluginKey = null;
            this.feedbackMessage   = null;
        }
    }

    private void CloseFeedback()
    {
        this.feedbackPluginKey       = null;
        this.feedbackMessage         = null;
        this.feedbackValidationError = string.Empty;
        ImGui.CloseCurrentPopup();
    }
}
