using System.Diagnostics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 列表行与详情面板共用的插件操作：统一命令提交、错误提示、文案与“更多”菜单。
/// </summary>
internal sealed class PluginActions
{
    private static readonly ModuleLog Log = ModuleLog.Create<PluginActions>();

    private readonly PluginOperationService      operations;
    private readonly CatalogQueryService         catalog;
    private readonly PluginPreferenceService     preferences;
    private readonly AutoUpdatePreferenceService autoUpdate;
    private readonly PluginHostService           host;
    private readonly ProfilePresetService        profiles;
    private readonly DalamudConfiguration        configuration;
    private readonly InstallerModalsView         modalsView;
    private readonly ProfileAndFolderModalsView  profileModals;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginActions"/> class.
    /// </summary>
    /// <param name="operations">插件操作服务。</param>
    /// <param name="catalog">插件目录查询服务。</param>
    /// <param name="preferences">插件偏好服务。</param>
    /// <param name="autoUpdate">自动更新偏好服务。</param>
    /// <param name="host">宿主交互服务。</param>
    /// <param name="profiles">方案与文件夹服务。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="modalsView">弹窗视图。</param>
    /// <param name="profileModals">方案与文件夹弹窗视图。</param>
    public PluginActions
    (
        PluginOperationService      operations,
        CatalogQueryService         catalog,
        PluginPreferenceService     preferences,
        AutoUpdatePreferenceService autoUpdate,
        PluginHostService           host,
        ProfilePresetService        profiles,
        DalamudConfiguration        configuration,
        InstallerModalsView         modalsView,
        ProfileAndFolderModalsView  profileModals
    )
    {
        this.operations    = operations  ?? throw new ArgumentNullException(nameof(operations));
        this.catalog       = catalog     ?? throw new ArgumentNullException(nameof(catalog));
        this.preferences   = preferences ?? throw new ArgumentNullException(nameof(preferences));
        this.autoUpdate    = autoUpdate  ?? throw new ArgumentNullException(nameof(autoUpdate));
        this.host          = host        ?? throw new ArgumentNullException(nameof(host));
        this.profiles      = profiles    ?? throw new ArgumentNullException(nameof(profiles));
        this.configuration = configuration;
        this.modalsView    = modalsView;
        this.profileModals = profileModals ?? throw new ArgumentNullException(nameof(profileModals));
    }

    /// <summary>
    /// 绘制启用开关并提交状态切换。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    public void DrawToggle(PluginRow row, bool isBusy)
    {
        var    enabled = row.CanToggle && !isBusy;
        string tooltip;
        if (isBusy)
            tooltip = BUSY_TOOLTIP;
        else if (enabled)
            tooltip = row.IsToggleChecked ?
                          "禁用" :
                          "启用";
        else
            tooltip = FirstNonEmpty(row.ToggleDisabledReason, row.WarningText) ?? "当前无法切换此插件状态。";

        if (InstallerWidgets.Toggle("##toggle", row.IsToggleChecked, enabled, tooltip))
            this.Report(this.operations.SubmitSetEnabled(row.PluginKey, !row.IsToggleChecked));
    }

    /// <summary>
    /// 绘制更新按钮。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    /// <param name="label">按钮文本。</param>
    public void DrawUpdateButton(PluginRow row, bool isBusy, string label)
    {
        if (InstallerWidgets.Button
            (
                "##update",
                label,
                ButtonKind.Primary,
                enabled: row.CanUpdate && !isBusy,
                tooltip: isBusy ?
                             BUSY_TOOLTIP :
                             $"更新至 {row.AvailableUpdateVersion}"
            ))
        {
            this.Report(this.operations.SubmitUpdate(row.PluginKey));
        }
    }

    /// <summary>
    /// 绘制安装按钮。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    /// <param name="label">按钮文本。</param>
    /// <param name="kind">按钮层级。</param>
    public void DrawInstallButton(PluginRow row, bool isBusy, string label, ButtonKind kind)
    {
        string tooltip;
        if (isBusy)
            tooltip = BUSY_TOOLTIP;
        else if (row.CanInstall)
            tooltip = $"安装 {row.VersionText}";
        else
            tooltip = FirstNonEmpty(row.WarningText) ?? "当前无法安装此插件。";

        if (InstallerWidgets.Button("##install", label, kind, enabled: row.CanInstall && !isBusy, tooltip: tooltip))
            this.Report(this.operations.SubmitInstall(row.RepoURL, row.InternalName, row.IsTesting));
    }

    /// <summary>
    /// 安装测试版。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    public void InstallTesting(PluginRow row) =>
        this.Report(this.operations.SubmitInstall(row.RepoURL, row.InternalName, true));

    /// <summary>
    /// 更新并启用插件。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    public void UpdateAndEnable(PluginRow row) =>
        this.Report(this.operations.SubmitUpdateAndEnable(row.PluginKey));

    /// <summary>
    /// 停止自动加载未能成功加载的插件。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    public void StopAutoLoad(PluginRow row) =>
        this.Report(this.operations.StopAutoLoad(row.PluginKey));

    /// <summary>
    /// 绘制删除图标按钮。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    public void DrawDeleteIconButton(PluginRow row, bool isBusy)
    {
        if (InstallerWidgets.IconButton
            (
                "##delete",
                row.ScheduledForDeletion ?
                    FontAwesomeIcon.Undo :
                    FontAwesomeIcon.TrashAlt,
                isBusy ?
                    BUSY_TOOLTIP :
                    GetDeleteLabel(row),
                row.ScheduledForDeletion ?
                    InstallerTheme.Warning :
                    InstallerTheme.TextMuted,
                !isBusy
            ))
        {
            this.Report(this.operations.SubmitUninstall(row.PluginKey));
        }
    }

    /// <summary>
    /// 绘制列表行右键菜单与详情“更多”菜单共用的菜单项。
    /// </summary>
    /// <param name="row">插件行数据。</param>
    /// <param name="isBusy">插件是否有进行中的操作。</param>
    /// <param name="detail">插件详情；列表行中为空，避免覆写详情缓存。</param>
    public void DrawMenuItems(PluginRow row, bool isBusy, PluginDetail? detail = null)
    {
        if (row.IsInstalled)
            this.DrawInstalledStateItems(row, isBusy, detail);
        else
            this.DrawAvailableStateItems(row, isBusy);

        if (!string.IsNullOrEmpty(detail?.RepoHomeURL) && IsHttps(detail.RepoHomeURL) && ImGui.MenuItem("打开插件主页"))
            OpenURL(detail.RepoHomeURL);

        if (ImGui.MenuItem("复制插件信息"))
        {
            var info = this.catalog.BuildPluginInfoText(row.PluginKey);
            if (!string.IsNullOrEmpty(info))
                InstallerClipboard.Copy(info, "插件信息");
        }

        if (detail == null && ImGui.MenuItem("全部标记为已查看"))
            this.preferences.MarkAllSeen();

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
    private void SetTestingOptIn(PluginRow row, bool optIn)
    {
        var result = this.preferences.SetTestingOptIn(row.PluginKey, optIn);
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

    private static string GetDeleteLabel(PluginRow row)
    {
        if (row.IsDev)
            return "移除本地插件";
        if (row.ScheduledForDeletion)
            return "取消计划删除";

        return row.RuntimeState is PluginState.Unloaded or PluginState.DependencyResolutionFailed ?
                   "删除插件" :
                   "下次重启时删除";
    }

    private static void OpenURL(string url)
    {
        try
        {
            using var process = Process.Start
            (
                new ProcessStartInfo
                {
                    FileName        = url,
                    UseShellExecute = true
                }
            );
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not open repository URL {RepoUrl}", url);
        }
    }

    private void DrawInstalledStateItems(PluginRow row, bool isBusy, PluginDetail? detail)
    {
        if (detail == null && row.IsLoaded && (row.HasMainUI || row.HasConfigUI))
        {
            if (row.HasMainUI && ImGui.MenuItem("打开主界面"))
                this.host.OpenMainUI(row.PluginKey);
            if (row.HasConfigUI && ImGui.MenuItem("打开设置"))
                this.host.OpenConfigUI(row.PluginKey);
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
            this.preferences.SetFavorite(row.PluginKey, !row.IsFavorite);

        if (ImGui.MenuItem("置顶", row.IsPinned))
            this.preferences.SetPinned(row.PluginKey, !row.IsPinned);

        if (this.configuration.DoPluginTest && !row.IsDev)
        {
            var optIn = detail?.TestingOptIn ?? row.IsTestingOptIn;
            if (ImGui.MenuItem("接收测试版", optIn, !row.IsTestingExclusive))
                this.SetTestingOptIn(row, !optIn);
        }

        if (!row.IsDev && row.WorkingPluginID != Guid.Empty)
            this.DrawAutoUpdateMenu(row);

        this.DrawFolderMenu(row, detail);

        if (this.profiles.GetProfileOverview().Profiles.Count > 1)
            this.DrawAllProfilesSyncMenu(row, isBusy);

        ImGui.Separator();
    }

    private void DrawAvailableStateItems(PluginRow row, bool isBusy)
    {
        if (this.configuration.DoPluginTest &&
            row.HasTestingAvailable         &&
            ImGui.MenuItem("安装测试版", false, row.CanInstallTesting && !isBusy))
        {
            this.InstallTesting(row);
        }

        if (ImGui.MenuItem
            (
                row.IsHidden ?
                    "取消隐藏" :
                    "隐藏"
            ))
            this.preferences.SetHidden(row.PluginKey, !row.IsHidden);

        ImGui.Separator();
    }

    private void DrawDataItems(PluginRow row, bool isBusy, PluginDetail? detail)
    {
        if (row.IsInstalled)
        {
            if (this.configuration.DevMode == true && ImGui.MenuItem("打开插件文件夹"))
                this.host.OpenFolder(row.PluginKey, PluginFolderKind.PluginDirectory);

            // 列表行不查询详情，无法预知配置是否存在，因此始终可点
            if (ImGui.MenuItem("打开配置文件", false, detail?.HasConfigFile ?? true))
                this.host.OpenFolder(row.PluginKey, PluginFolderKind.ConfigFile);

            if (ImGui.MenuItem("打开配置文件夹", false, detail?.HasConfigDir ?? true))
                this.host.OpenFolder(row.PluginKey, PluginFolderKind.ConfigDirectory);

            ImGui.Separator();
        }

        if (ImGui.MenuItem
            (
                row.IsInstalled ?
                    "重置数据并重载……" :
                    "重置数据……"
            ))
            this.modalsView.ShowResetConfigModal(row.PluginKey, row.DisplayName, row.IsInstalled && (detail?.TestingOptIn ?? row.IsTesting));

        if (!row.IsInstalled)
            return;

        var canDelete = row.CanDelete && !isBusy;

        using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.Error, canDelete && !row.ScheduledForDeletion))
        {
            if (ImGui.MenuItem
                (
                    row.CanDelete || row.IsDev ?
                        GetDeleteLabel(row) :
                        "删除插件（需先禁用）",
                    false,
                    canDelete
                ))
                this.Report(this.operations.SubmitUninstall(row.PluginKey));
        }
    }

    private void DrawAutoUpdateMenu(PluginRow row)
    {
        using var menu = ImRaii.Menu("自动更新");
        if (!menu)
            return;

        if (ImGui.MenuItem("跟随全局", row.AutoUpdateOverride == null))
            this.autoUpdate.SetPluginPreference(row.WorkingPluginID, null);

        if (ImGui.MenuItem("总是更新", row.AutoUpdateOverride == AutoUpdatePreference.OptKind.AlwaysUpdate))
            this.autoUpdate.SetPluginPreference(row.WorkingPluginID, AutoUpdatePreference.OptKind.AlwaysUpdate);

        if (ImGui.MenuItem("从不更新", row.AutoUpdateOverride == AutoUpdatePreference.OptKind.NeverUpdate))
            this.autoUpdate.SetPluginPreference(row.WorkingPluginID, AutoUpdatePreference.OptKind.NeverUpdate);
    }

    private void DrawFolderMenu(PluginRow row, PluginDetail? detail)
    {
        using var menu = ImRaii.Menu("文件夹");
        if (!menu)
            return;

        var memberships = detail?.Folders ?? this.profiles.GetPluginFolderMemberships(row.WorkingPluginID, row.InternalName);
        var hasAny      = false;

        foreach (var folder in memberships)
        {
            using var id       = ImRaii.PushId(folder.FolderGUID.ToString("N"));
            var       inFolder = folder.IsInFolder;
            hasAny |= inFolder;
            if (ImGui.Checkbox(folder.FolderName, ref inFolder))
                this.Report(this.profiles.TogglePluginInFolder(row.PluginKey, folder.FolderGUID, inFolder));
        }

        if (memberships.Count > 0)
            ImGui.Separator();

        if (ImGui.MenuItem("新建文件夹……"))
        {
            var pluginKey = row.PluginKey;
            this.profileModals.ShowTextPrompt
            (
                "新建文件夹",
                string.Empty,
                "创建",
                name =>
                {
                    var created = this.profiles.CreateFolder(name);
                    if (created.Success)
                        this.Report(this.profiles.TogglePluginInFolder(pluginKey, created.Value, true));
                    else if (!string.IsNullOrEmpty(created.ErrorMessage))
                        this.modalsView.ShowError(created.ErrorMessage);
                }
            );
        }

        if (hasAny && ImGui.MenuItem("从所有文件夹移除"))
            this.Report(this.profiles.RemovePluginFromAllFolders(row.PluginKey));
    }

    private void DrawAllProfilesSyncMenu(PluginRow row, bool isBusy)
    {
        using var menu = ImRaii.Menu("同步到所有方案");
        if (!menu)
            return;

        if (ImGui.MenuItem("在所有方案中启用", false, !isBusy))
            this.Report(this.profiles.SetPluginEnabledInAllProfiles(row.PluginKey, true));

        if (ImGui.MenuItem("在所有方案中禁用", false, !isBusy))
            this.Report(this.profiles.SetPluginEnabledInAllProfiles(row.PluginKey, false));
    }

    #region 常量

    private const string BUSY_TOOLTIP = "操作进行中，请稍候。";

    #endregion
}
