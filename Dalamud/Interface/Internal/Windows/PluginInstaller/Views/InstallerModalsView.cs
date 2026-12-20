using System.Collections.Concurrent;
using System.Diagnostics;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Colors;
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

    private const string ErrorModalTitle = "安装器错误###XlInstallerErrorModal";
    private const string UpdateModalTitle = "可用更新###XlInstallerUpdateModal";
    private const string TestingWarningModalTitle = "警告###InstallerTestingWarning";
    private const string ResetConfigModalTitle = "警告###InstallerDeletePluginConfigWarning";
    private const string FeedbackModalTitle = "发送反馈###XlInstallerFeedbackModal";

    private readonly string ownerWindowName;
    private readonly PluginInstallerBackend backend;
    private readonly ConcurrentQueue<string> pendingErrors = new();

    private bool disposed;

    private bool errorModalOpen = true;
    private bool errorModalVisible;
    private string errorModalMessage = string.Empty;

    private bool updateModalOpen = true;
    private bool openUpdateModalNextFrame;
    private string? updateModalPluginKey;
    private string updateModalPluginName = string.Empty;

    private bool testingWarningModalOpen = true;
    private bool openTestingWarningNextFrame;

    private bool resetConfigModalOpen = true;
    private bool openResetConfigNextFrame;
    private bool resetConfigExplainTesting;
    private string? resetConfigPluginKey;
    private string resetConfigPluginName = string.Empty;

    private bool feedbackModalOpen = true;
    private bool openFeedbackNextFrame;
    private bool feedbackKeepDraft;
    private bool feedbackIsTesting;
    private bool feedbackHasUpdate;
    private string feedbackBody = string.Empty;
    private string feedbackContact = string.Empty;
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
    /// 线程安全地将错误消息加入队列，在下一绘制帧弹窗提示。
    /// </summary>
    /// <param name="message">要显示的错误文本。</param>
    public void ShowError(string message)
    {
        if (this.disposed || string.IsNullOrWhiteSpace(message))
            return;

        this.pendingErrors.Enqueue(message);
    }

    /// <summary>
    /// 请求打开“启用前发现可用更新”确认弹窗。
    /// </summary>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <param name="pluginName">插件显示名。</param>
    public void ShowUpdateBeforeEnableModal(string pluginKey, string pluginName)
    {
        if (this.disposed)
            return;

        this.updateModalPluginKey = pluginKey;
        this.updateModalPluginName = pluginName ?? string.Empty;
        this.updateModalOpen = true;
        this.openUpdateModalNextFrame = true;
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
    /// 请求打开退出测试版降级警告弹窗。
    /// </summary>
    public void ShowTestingDowngradeWarning()
    {
        if (this.disposed)
            return;

        this.testingWarningModalOpen = true;
        this.openTestingWarningNextFrame = true;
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
        this.feedbackKeepDraft = false;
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

        this.DrawErrorModal();
        this.DrawUpdateModal();
        this.DrawTestingWarningModal();
        this.DrawResetConfigModal();
        this.DrawFeedbackModal();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        while (this.pendingErrors.TryDequeue(out _))
        {
        }

        this.feedbackPluginKey = null;
        this.feedbackMessage = null;
        this.updateModalPluginKey = null;
        this.resetConfigPluginKey = null;
    }

    private void DrawErrorModal()
    {
        var openNow = false;
        while (this.pendingErrors.TryDequeue(out var message))
        {
            if (this.errorModalVisible)
            {
                this.errorModalMessage = string.IsNullOrEmpty(this.errorModalMessage)
                    ? message
                    : $"{this.errorModalMessage}\n\n{message}";
            }
            else
            {
                this.errorModalMessage = openNow && !string.IsNullOrEmpty(this.errorModalMessage)
                    ? $"{this.errorModalMessage}\n\n{message}"
                    : message;
                openNow = true;
            }
        }

        if (openNow)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(ErrorModalTitle);
            this.errorModalOpen = true;
            this.errorModalVisible = true;
        }

        var modalDrawn = false;
        if (ImGui.BeginPopupModal(ErrorModalTitle, ref this.errorModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            modalDrawn = true;
            ImGui.TextWrapped(this.errorModalMessage);
            ImGui.Spacing();

            var buttonWidth = 120f * ImGuiHelpers.GlobalScale;
            var buttonHeight = 36f * ImGuiHelpers.GlobalScale;
            var spacing = ImGui.GetStyle().ItemSpacing.X;
            ImGui.SetCursorPosX(MathF.Max(0f, (ImGui.GetWindowWidth() - ((buttonWidth * 2f) + spacing)) * 0.5f));

            if (ImGui.Button("确定", new Vector2(buttonWidth, buttonHeight)))
            {
                ImGui.CloseCurrentPopup();
                this.errorModalVisible = false;
            }

            ImGui.SameLine();

            if (ImGui.Button("查看日志", new Vector2(buttonWidth, buttonHeight)))
            {
                ImGui.CloseCurrentPopup();
                this.errorModalVisible = false;
                Service<DalamudInterface>.Get().OpenLogWindow();
            }

            ImGui.EndPopup();
        }

        if (!modalDrawn && !openNow)
            this.errorModalVisible = false;
    }

    private void DrawUpdateModal()
    {
        if (this.updateModalPluginKey == null)
            return;

        if (this.openUpdateModalNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(UpdateModalTitle);
            this.openUpdateModalNextFrame = false;
            this.updateModalOpen = true;
        }

        if (ImGui.BeginPopupModal(UpdateModalTitle, ref this.updateModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            ImGui.TextWrapped($"插件“{this.updateModalPluginName}”有可用更新\n是否在启用前更新？\n更新将修复错误和不兼容问题，并可能添加新功能");
            ImGui.Spacing();

            var buttonWidth = 120f * ImGuiHelpers.GlobalScale;
            var buttonHeight = 36f * ImGuiHelpers.GlobalScale;
            var spacing = ImGui.GetStyle().ItemSpacing.X;
            ImGui.SetCursorPosX(MathF.Max(0f, (ImGui.GetWindowWidth() - ((buttonWidth * 2f) + spacing)) * 0.5f));

            var pluginKey = this.updateModalPluginKey;
            var caps = this.backend.GetPluginCapabilities(pluginKey);
            using (ImRaii.Disabled(!caps.CanUpdate))
            {
                if (ImGui.Button("更新插件", new Vector2(buttonWidth, buttonHeight)))
                {
                    ImGui.CloseCurrentPopup();
                    this.updateModalPluginKey = null;

                    var result = this.backend.SubmitUpdate(pluginKey);
                    if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                        this.ShowError(result.ErrorMessage);
                }
            }

            ImGui.SameLine();

            using (ImRaii.Disabled(!caps.CanEnable))
            {
                if (ImGui.Button("仅启用", new Vector2(buttonWidth, buttonHeight)))
                {
                    ImGui.CloseCurrentPopup();
                    this.updateModalPluginKey = null;

                    var result = this.backend.SubmitSetEnabled(pluginKey, true);
                    if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                        this.ShowError(result.ErrorMessage);
                }
            }

            ImGui.EndPopup();
        }
        else if (!this.updateModalOpen)
        {
            this.updateModalPluginKey = null;
        }
    }

    private void DrawTestingWarningModal()
    {
        if (this.openTestingWarningNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(TestingWarningModalTitle);
            this.openTestingWarningNextFrame = false;
            this.testingWarningModalOpen = true;
        }

        if (ImGui.BeginPopupModal(TestingWarningModalTitle, ref this.testingWarningModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            ImGui.TextWrapped("注意：退出插件测试版后，将继续使用测试版，直到删除并重新安装插件，或者插件的非测试版本更新\n手动降级可能会丢失此插件的设置");

            ImGuiHelpers.ScaledDummy(10);

            var buttonWidth = 120f * ImGuiHelpers.GlobalScale;
            var buttonHeight = 36f * ImGuiHelpers.GlobalScale;
            ImGui.SetCursorPosX(MathF.Max(0f, (ImGui.GetWindowWidth() - buttonWidth) * 0.5f));

            if (ImGui.Button("确定", new Vector2(buttonWidth, buttonHeight)))
                ImGui.CloseCurrentPopup();

            ImGui.EndPopup();
        }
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

        if (this.openFeedbackNextFrame && !this.errorModalVisible)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(FeedbackModalTitle);
            this.openFeedbackNextFrame = false;
            this.feedbackModalOpen = true;

            if (!this.feedbackKeepDraft)
            {
                this.feedbackBody = string.Empty;
                this.feedbackContact = Service<DalamudConfiguration>.Get().LastFeedbackContactDetails ?? string.Empty;
                this.feedbackIncludeException = true;
            }
            else
            {
                this.feedbackKeepDraft = false;
            }
        }

        if (ImGui.BeginPopupModal(FeedbackModalTitle, ref this.feedbackModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            ImGui.Text($"可在此处向插件“{this.feedbackPluginName}”的开发者发送反馈。");

            if (!string.IsNullOrEmpty(this.feedbackMessage))
                ImGui.TextWrapped(this.feedbackMessage);

            if (this.feedbackHasUpdate)
                ImGui.TextColored(ImGuiColors.AttentionForeground, "此插件有新版本可用，请在报告问题前先更新");

            ImGui.Spacing();

            ImGui.InputTextMultiline("###FeedbackContent"u8, ref this.feedbackBody, 1000, ImGuiHelpers.ScaledVector2(400, 200));

            ImGui.Spacing();

            ImGui.InputText("联系信息", ref this.feedbackContact, 100);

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

            ImGui.TextColored(ImGuiColors.DalamudGrey, "此选项可以为插件开发者提供关于具体问题的有用反馈");

            ImGui.Spacing();

            ImGui.TextColored(
                ImGuiColors.DalamudGrey,
                "所有插件开发者都将能够看到反馈内容\n请勿包含任何个人或敏感信息\n如选择包含最后的错误信息，可能会包含诸如 Windows 用户名等信息\n\n收集的反馈不会存储在服务端，而是直接转发到 Discord");

            var buttonWidth = 120f * ImGuiHelpers.GlobalScale;
            var buttonHeight = 36f * ImGuiHelpers.GlobalScale;
            ImGui.SetCursorPosX(MathF.Max(0f, (ImGui.GetWindowWidth() - buttonWidth) * 0.5f));

            if (ImGui.Button("确定", new Vector2(buttonWidth, buttonHeight)))
            {
                if (string.IsNullOrWhiteSpace(this.feedbackContact))
                {
                    this.feedbackKeepDraft = true;
                    this.openFeedbackNextFrame = true;
                    ImGui.CloseCurrentPopup();
                    this.ShowError("未提供联系信息，需要联系信息来回复问题，或请求额外信息以解决问题");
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
