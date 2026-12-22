using System.Diagnostics;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 列表行与详情面板共用的插件操作：统一命令提交、错误提示、文案与“更多”菜单。
/// </summary>
internal sealed class PluginActions
{
    private const string BusyTooltip = "操作进行中，请稍候";

    private static readonly ModuleLog Log = ModuleLog.Create<PluginActions>();

    private readonly PluginInstallerBackend backend;
    private readonly DalamudConfiguration configuration;
    private readonly InstallerModalsView modalsView;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginActions"/> class.
    /// </summary>
    /// <param name="backend">安装器后端协调器。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="modalsView">弹窗视图。</param>
    public PluginActions(
        PluginInstallerBackend backend,
        DalamudConfiguration configuration,
        InstallerModalsView modalsView)
    {
        this.backend = backend;
        this.configuration = configuration;
        this.modalsView = modalsView;
    }

    /// <summary>
    /// 绘制启用开关并提交状态切换。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    public void DrawToggle(PluginRowDto row, bool isBusy)
    {
        var enabled = row.CanToggle && !isBusy;
        string tooltip;
        if (isBusy)
            tooltip = BusyTooltip;
        else if (enabled)
            tooltip = row.IsToggleChecked ? "禁用" : "启用";
        else
            tooltip = FirstNonEmpty(row.ToggleDisabledReason, row.WarningText) ?? "当前无法切换此插件状态";

        if (InstallerWidgets.Toggle("##toggle", row.IsToggleChecked, enabled, tooltip))
            this.Report(this.backend.SubmitSetEnabled(row.PluginKey, !row.IsToggleChecked));
    }

    /// <summary>
    /// 绘制更新按钮。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    /// <param name="label">按钮文本。</param>
    public void DrawUpdateButton(PluginRowDto row, bool isBusy, string label)
    {
        if (InstallerWidgets.Button(
            "##update",
            label,
            ButtonKind.Primary,
            enabled: row.CanUpdate && !isBusy,
            tooltip: isBusy ? BusyTooltip : $"更新至 {row.AvailableUpdateVersion}"))
        {
            this.Report(this.backend.SubmitUpdate(row.PluginKey));
        }
    }

    /// <summary>
    /// 绘制安装按钮。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    /// <param name="label">按钮文本。</param>
    /// <param name="kind">按钮层级。</param>
    public void DrawInstallButton(PluginRowDto row, bool isBusy, string label, ButtonKind kind)
    {
        var tooltip = isBusy
            ? BusyTooltip
            : row.CanInstall
                ? $"安装 {row.VersionText}"
                : FirstNonEmpty(row.WarningText) ?? "当前无法安装此插件";
        if (InstallerWidgets.Button("##install", label, kind, enabled: row.CanInstall && !isBusy, tooltip: tooltip))
            this.Report(this.backend.SubmitInstall(row.RepoUrl, row.InternalName, row.IsTesting));
    }

    /// <summary>
    /// 安装测试版。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    public void InstallTesting(PluginRowDto row) =>
        this.Report(this.backend.SubmitInstall(row.RepoUrl, row.InternalName, true));

    /// <summary>
    /// 更新并启用插件。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    public void UpdateAndEnable(PluginRowDto row) =>
        this.Report(this.backend.SubmitUpdateAndEnable(row.PluginKey));

    /// <summary>
    /// 停止自动加载未能成功加载的插件。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    public void StopAutoLoad(PluginRowDto row)
    {
        var result = this.backend.StopAutoLoad(row.PluginKey);
        if (result.Success)
            this.modalsView.ShowSuccess($"{row.DisplayName} 已不再自动加载，重新启用即可恢复");
        else
            this.Report(result);
    }

    /// <summary>
    /// 绘制删除图标按钮。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    public void DrawDeleteIconButton(PluginRowDto row, bool isBusy)
    {
        if (InstallerWidgets.IconButton(
            "##delete",
            row.ScheduledForDeletion ? FontAwesomeIcon.Undo : FontAwesomeIcon.TrashAlt,
            isBusy ? BusyTooltip : GetDeleteLabel(row),
            row.ScheduledForDeletion ? InstallerTheme.Warning : InstallerTheme.TextMuted,
            !isBusy))
        {
            this.Report(this.backend.SubmitUninstall(row.PluginKey));
        }
    }

    /// <summary>
    /// 绘制列表行右键菜单与详情“更多”菜单共用的菜单项。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    /// <param name="detail">插件详情；列表行中为空，避免覆写详情缓存。</param>
    public void DrawMenuItems(PluginRowDto row, bool isBusy, PluginDetailDto? detail = null)
    {
        if (row.IsInstalled)
            this.DrawInstalledStateItems(row, isBusy, detail);
        else
            this.DrawAvailableStateItems(row, isBusy);

        if (!string.IsNullOrEmpty(detail?.RepoHomeUrl) && IsHttps(detail.RepoHomeUrl) && ImGui.MenuItem("打开插件主页"))
            OpenUrl(detail.RepoHomeUrl);

        if (ImGui.MenuItem("复制插件信息"))
        {
            var info = this.backend.BuildPluginInfoText(row.PluginKey);
            if (!string.IsNullOrEmpty(info))
                InstallerClipboard.Copy(info, "插件信息");
        }

        if (detail is { AcceptsFeedback: true } && !row.IsOutdated && ImGui.MenuItem("发送反馈"))
        {
            this.modalsView.ShowFeedbackModal(
                row.PluginKey,
                row.DisplayName,
                detail.FeedbackMessage,
                row.AvailableUpdateVersion != null,
                row.IsTesting);
        }

        if (detail == null && ImGui.MenuItem("全部标记为已查看"))
            this.backend.MarkAllSeen();

        ImGui.Separator();
        this.DrawDataItems(row, isBusy, detail);
    }

    /// <summary>
    /// 提示命令失败原因；成功时不产生提示。
    /// </summary>
    /// <param name="result">命令结果。</param>
    public void Report(CommandResult result)
    {
        if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
            this.modalsView.ShowError(result.ErrorMessage);
    }

    /// <summary>
    /// 设置是否接收测试版。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="optIn">是否接收。</param>
    private void SetTestingOptIn(PluginRowDto row, bool optIn)
    {
        var result = this.backend.SetTestingOptIn(row.PluginKey, optIn);
        if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
            this.modalsView.ShowError(result.ErrorMessage);
        else if (result.ShouldWarnDowngrade)
            this.modalsView.ShowTestingDowngradeWarning();
    }

    private static string? FirstNonEmpty(params ReadOnlySpan<string?> values)
    {
        foreach (var value in values)
        {
            if (!string.IsNullOrEmpty(value))
                return value;
        }

        return null;
    }

    private static bool IsHttps(string url) => url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    private static string GetDeleteLabel(PluginRowDto row)
    {
        if (row.IsDev)
            return "移除本地插件";
        if (row.ScheduledForDeletion)
            return "取消计划删除";

        return row.RuntimeState is PluginState.Unloaded or PluginState.DependencyResolutionFailed
            ? "删除插件"
            : "下次重启时删除";
    }

    private static void OpenUrl(string url)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = url,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not open repository URL {RepoUrl}", url);
        }
    }

    private void DrawInstalledStateItems(PluginRowDto row, bool isBusy, PluginDetailDto? detail)
    {
        if (detail == null && row.IsLoaded && (row.HasMainUi || row.HasConfigUi))
        {
            if (row.HasMainUi && ImGui.MenuItem("打开主界面"))
                this.backend.OpenPluginMainUi(row.PluginKey);
            if (row.HasConfigUi && ImGui.MenuItem("打开设置"))
                this.backend.OpenPluginConfigUi(row.PluginKey);
            ImGui.Separator();
        }

        if (row is { AvailableUpdateVersion: not null, IsToggleChecked: false, IsDev: false } &&
            ImGui.MenuItem("更新并启用", false, row.CanUpdate && !isBusy))
        {
            this.UpdateAndEnable(row);
        }

        if (row.CanStopAutoLoad && ImGui.MenuItem("不再自动加载", false, !isBusy))
            this.StopAutoLoad(row);

        if (ImGui.MenuItem("收藏", row.IsFavorite))
            this.backend.SetPluginFavorite(row.PluginKey, !row.IsFavorite);

        if (ImGui.MenuItem("置顶", row.IsPinned))
            this.backend.SetPluginPinned(row.PluginKey, !row.IsPinned);

        if (this.configuration.DoPluginTest && !row.IsDev)
        {
            var optIn = detail?.TestingOptIn ?? row.IsTestingOptIn;
            if (ImGui.MenuItem("接收测试版", optIn, !row.IsTestingExclusive))
                this.SetTestingOptIn(row, !optIn);
        }

        if (detail is { SupportsProfiles: true } && this.configuration.ProfilesEnabled)
            this.DrawProfileMenu(detail);

        ImGui.Separator();
    }

    private void DrawAvailableStateItems(PluginRowDto row, bool isBusy)
    {
        if (this.configuration.DoPluginTest && row.HasTestingAvailable &&
            ImGui.MenuItem("安装测试版", false, row.CanInstallTesting && !isBusy))
        {
            this.InstallTesting(row);
        }

        if (ImGui.MenuItem(row.IsHidden ? "取消隐藏" : "隐藏"))
            this.backend.SetPluginHidden(row.PluginKey, !row.IsHidden);

        ImGui.Separator();
    }

    private void DrawDataItems(PluginRowDto row, bool isBusy, PluginDetailDto? detail)
    {
        if (row.IsInstalled)
        {
            if (this.configuration.DevMode == true && ImGui.MenuItem("打开插件文件夹"))
                this.backend.OpenPluginFolder(row.PluginKey, "plugin");

            // 列表行不查询详情，无法预知配置是否存在，因此始终可点
            if (ImGui.MenuItem("打开配置文件", false, detail?.HasConfigFile ?? true))
                this.backend.OpenPluginFolder(row.PluginKey, "configFile");

            if (ImGui.MenuItem("打开配置文件夹", false, detail?.HasConfigDir ?? true))
                this.backend.OpenPluginFolder(row.PluginKey, "configDir");

            ImGui.Separator();
        }

        if (ImGui.MenuItem(row.IsInstalled ? "重置数据并重载……" : "重置数据……"))
            this.modalsView.ShowResetConfigModal(row.PluginKey, row.DisplayName, row.IsInstalled && (detail?.TestingOptIn ?? row.IsTesting));

        if (!row.IsInstalled)
            return;

        var canDelete = row.CanDelete && !isBusy;
        using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.Error, canDelete && !row.ScheduledForDeletion))
        {
            if (ImGui.MenuItem(row.CanDelete || row.IsDev ? GetDeleteLabel(row) : "删除插件（需先禁用）", false, canDelete))
                this.Report(this.backend.SubmitUninstall(row.PluginKey));
        }
    }

    private void DrawProfileMenu(PluginDetailDto detail)
    {
        using var menu = ImRaii.Menu("插件合集");
        if (!menu)
            return;

        if (detail.Profiles.Count == 0)
        {
            ImGui.MenuItem("还没有合集", false, false);
            return;
        }

        foreach (var profile in detail.Profiles)
        {
            using var id = ImRaii.PushId(profile.ProfileGuid.ToString("N"));
            var inProfile = profile.IsPluginEnabledInProfile;
            if (ImGui.Checkbox(profile.ProfileName, ref inProfile))
                this.backend.TogglePluginInProfile(detail.Summary.PluginKey, profile.ProfileGuid, inProfile);
        }

        ImGui.Separator();
        if (ImGui.MenuItem("从所有合集中移除"))
            this.backend.RemovePluginFromAllCustomProfiles(detail.Summary.PluginKey);
    }
}
