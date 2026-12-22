using System.Diagnostics;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Colors;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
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

    private const string ResetConfigModalTitle = "警告###InstallerDeletePluginConfigWarning";
    private const string FeedbackModalTitle = "发送反馈###XlInstallerFeedbackModal";

    private readonly string ownerWindowName;
    private readonly PluginInstallerBackend backend;

    private bool disposed;

    private bool resetConfigModalOpen = true;
    private bool openResetConfigNextFrame;
    private bool resetConfigExplainTesting;
    private string? resetConfigPluginKey;
    private string resetConfigPluginName = string.Empty;

    private bool feedbackModalOpen = true;
    private bool openFeedbackNextFrame;
    private bool feedbackIsTesting;
    private bool feedbackHasUpdate;
    private string feedbackBody = string.Empty;
    private string feedbackContact = string.Empty;
    private string feedbackValidationError = string.Empty;
    private bool feedbackIncludeException = true;
    private string? feedbackPluginKey;
    private string feedbackPluginName = string.Empty;
    private string? feedbackMessage;

    /// <summary>
    /// Initializes a new instance of the <see cref="InstallerModalsView"/> class.
    /// </summary>
    /// <param name="ownerWindowName">宿主窗口 ImGui 名称，用于从游戏画面外弹出模态框时请求焦点。</param>
    /// <param name="backend">安装器后端协调器。</param>
    public InstallerModalsView(string ownerWindowName, PluginInstallerBackend backend)
    {
        this.ownerWindowName = ownerWindowName;
        this.backend = backend;
    }

    /// <summary>
    /// 以非阻塞通知提示错误消息。
    /// </summary>
    /// <param name="message">要显示的错误文本。</param>
    public void ShowError(string message)
    {
        if (this.disposed || string.IsNullOrWhiteSpace(message))
            return;

        Service<NotificationManager>.GetNullable()?.AddNotification(new Notification
        {
            Content = message,
            Title = "插件安装器",
            Type = NotificationType.Error,
        });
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

        this.resetConfigPluginKey = pluginKey;
        this.resetConfigPluginName = pluginName ?? string.Empty;
        this.resetConfigExplainTesting = explainTesting;
        this.resetConfigModalOpen = true;
        this.openResetConfigNextFrame = true;
    }

    /// <summary>
    /// 以非阻塞警告通知提示已退出测试通道。
    /// </summary>
    public void ShowTestingDowngradeWarning()
    {
        if (this.disposed)
            return;

        Service<NotificationManager>.GetNullable()?.AddNotification(new Notification
        {
            Content = "当前测试版将继续使用，直到正式版更新",
            Title = "已退出测试通道",
            Type = NotificationType.Warning,
        });
    }

    /// <summary>
    /// 请求打开发送反馈弹窗。
    /// </summary>
    /// <param name="pluginKey">目标插件唯一键。</param>
    /// <param name="pluginName">目标插件显示名。</param>
    /// <param name="feedbackMessage">可选的开发者反馈提示信息。</param>
    /// <param name="hasUpdate">当前是否存在可用更新。</param>
    /// <param name="isTesting">是否为测试版。</param>
    public void ShowFeedbackModal(
        string pluginKey,
        string pluginName,
        string? feedbackMessage,
        bool hasUpdate,
        bool isTesting)
    {
        if (this.disposed)
            return;

        this.feedbackPluginKey = pluginKey;
        this.feedbackPluginName = pluginName ?? string.Empty;
        this.feedbackMessage = feedbackMessage;
        this.feedbackHasUpdate = hasUpdate;
        this.feedbackIsTesting = isTesting;
        this.feedbackValidationError = string.Empty;
        this.feedbackModalOpen = true;
        this.openFeedbackNextFrame = true;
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

        this.disposed = true;
        this.feedbackPluginKey = null;
        this.feedbackMessage = null;
        this.feedbackValidationError = string.Empty;
        this.resetConfigPluginKey = null;
    }

    private void DrawResetConfigModal()
    {
        if (this.resetConfigPluginKey == null)
            return;

        if (this.openResetConfigNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(ResetConfigModalTitle);
            this.openResetConfigNextFrame = false;
            this.resetConfigModalOpen = true;
        }

        if (ImGui.BeginPopupModal(ResetConfigModalTitle, ref this.resetConfigModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            if (this.resetConfigExplainTesting)
            {
                using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.WarningForeground))
                    ImGui.TextWrapped("如仅想禁用测试版，请勿选择此选项");
            }

            ImGui.TextWrapped($"确定要删除 {this.resetConfigPluginName} 的所有数据和配置吗？\n将丢失此插件的所有设置");
            ImGui.Spacing();

            var buttonWidth = 120f * ImGuiHelpers.GlobalScale;
            var buttonHeight = 36f * ImGuiHelpers.GlobalScale;
            var spacing = ImGui.GetStyle().ItemSpacing.X;
            ImGui.SetCursorPosX(MathF.Max(0f, (ImGui.GetWindowWidth() - ((buttonWidth * 2f) + spacing)) * 0.5f));

            if (ImGui.Button("是", new Vector2(buttonWidth, buttonHeight)))
            {
                var pluginKey = this.resetConfigPluginKey;
                this.resetConfigPluginKey = null;
                ImGui.CloseCurrentPopup();

                var result = this.backend.SubmitResetConfig(pluginKey);
                if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                    this.ShowError(result.ErrorMessage);
            }

            ImGui.SameLine();

            if (ImGui.Button("否", new Vector2(buttonWidth, buttonHeight)))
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
            ImGui.OpenPopup(FeedbackModalTitle);
            this.openFeedbackNextFrame = false;
            this.feedbackModalOpen = true;
            this.feedbackBody = string.Empty;
            this.feedbackContact = Service<DalamudConfiguration>.Get().LastFeedbackContactDetails ?? string.Empty;
            this.feedbackValidationError = string.Empty;
            this.feedbackIncludeException = true;
        }

        if (ImGui.BeginPopupModal(FeedbackModalTitle, ref this.feedbackModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            ImGui.Text($"向“{this.feedbackPluginName}”的开发者发送反馈");

            if (!string.IsNullOrEmpty(this.feedbackMessage))
                ImGui.TextWrapped(this.feedbackMessage);

            if (this.feedbackHasUpdate)
                ImGui.TextColored(ImGuiColors.AttentionForeground, "此插件有新版本可用，请在报告问题前先更新");

            ImGui.Spacing();

            ImGui.InputTextMultiline("###FeedbackContent"u8, ref this.feedbackBody, 1000, ImGuiHelpers.ScaledVector2(400, 200));

            ImGui.Spacing();

            if (ImGui.InputText("联系信息", ref this.feedbackContact, 100) && !string.IsNullOrWhiteSpace(this.feedbackContact))
                this.feedbackValidationError = string.Empty;

            ImGui.SameLine();

            if (ImGui.Button("加入 XIVLauncher 与 Dalamud 的 Discord 服务器"))
            {
                try
                {
                    Process.Start(new ProcessStartInfo("https://goat.place/") { UseShellExecute = true });
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Could not open Discord invite URL");
                }
            }

            ImGui.Text("接受 Discord 用户名和电子邮件地址\n如提交 Discord 用户名，请加入 Discord 服务器，以便更容易联系");
            ImGui.TextColored(ImGuiColors.WarningForeground, "请勿提交游戏内角色名称");

            ImGui.Spacing();

            using (ImRaii.Disabled())
                ImGui.Checkbox("包含最后的错误信息", ref this.feedbackIncludeException);

            ImGui.Spacing();

            ImGui.TextColored(
                ImGuiColors.DalamudGrey,
                "所有插件开发者均可看到反馈内容，请勿包含个人或敏感信息。\n附带的错误信息可能包含 Windows 用户名等本地路径信息。");

            if (!string.IsNullOrEmpty(this.feedbackValidationError))
            {
                ImGui.Spacing();
                ImGui.TextColored(ImGuiColors.ErrorForeground, this.feedbackValidationError);
            }

            var buttonWidth = 120f * ImGuiHelpers.GlobalScale;
            var buttonHeight = 36f * ImGuiHelpers.GlobalScale;
            ImGui.SetCursorPosX(MathF.Max(0f, (ImGui.GetWindowWidth() - buttonWidth) * 0.5f));

            if (ImGui.Button("确定", new Vector2(buttonWidth, buttonHeight)))
            {
                if (string.IsNullOrWhiteSpace(this.feedbackContact))
                {
                    this.feedbackValidationError = "请填写联系信息以便开发者回复";
                }
                else
                {
                    var pluginKey = this.feedbackPluginKey;
                    var isTesting = this.feedbackIsTesting;
                    var body = this.feedbackBody;
                    var contact = this.feedbackContact;
                    var includeException = this.feedbackIncludeException;

                    this.backend.SubmitFeedback(pluginKey, isTesting, body, contact, includeException);

                    var config = Service<DalamudConfiguration>.Get();
                    config.LastFeedbackContactDetails = contact;
                    config.QueueSave();

                    this.feedbackPluginKey = null;
                    this.feedbackMessage = null;
                    this.feedbackValidationError = string.Empty;
                    ImGui.CloseCurrentPopup();
                }
            }

            ImGui.EndPopup();
        }
        else if (!this.feedbackModalOpen && !this.openFeedbackNextFrame)
        {
            this.feedbackPluginKey = null;
            this.feedbackMessage = null;
        }
    }
}
