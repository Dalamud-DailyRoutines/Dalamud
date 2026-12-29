using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Views;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller;

/// <summary>
/// 插件合集管理视图（左右分栏，基于 <see cref="ProfilePresetService"/>）。
/// </summary>
internal sealed class ProfileManagerWidget : IDisposable
{
    private const string ImportModalId        = "导入合集分享码###XlImportPresetModal";
    private const string DeleteConfirmModalId = "删除合集###XlDeletePresetConfirmModal";

    private readonly ProfilePresetService                         profiles;
    private readonly Action<string>                               showError;
    private readonly Dictionary<Guid, Dictionary<string, string>> selectedMissingSourcesByPreset = [];

    private          PresetOverview?                       cachedOverview;
    private          IReadOnlyList<PresetInstalledPlugin>? cachedInstalledPlugins;
    private volatile bool                                     overviewDirty         = true;
    private volatile bool                                     installedPluginsDirty = true;

    private Guid?  selectedPresetGuid;
    private Guid?  lastSyncedNameGuid;
    private string presetNameEdit = string.Empty;

    private string pluginSearch = string.Empty;
    private bool   onlyShowEnabled;
    private bool   onlyShowInPreset;

    private bool   openImportModalNextFrame;
    private string importCodeInput = string.Empty;
    private string importError     = string.Empty;

    private Guid?  pendingDeletePresetGuid;
    private string pendingDeletePresetName = string.Empty;
    private bool   openDeleteConfirmNextFrame;

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileManagerWidget"/> class.
    /// </summary>
    /// <param name="profiles">合集管理服务。</param>
    /// <param name="showError">错误提示回调。</param>
    public ProfileManagerWidget(ProfilePresetService profiles, Action<string> showError)
    {
        this.profiles                 =  profiles  ?? throw new ArgumentNullException(nameof(profiles));
        this.showError                =  showError ?? throw new ArgumentNullException(nameof(showError));
        this.profiles.OverviewChanged += this.OnOverviewChanged;
    }

    /// <summary>
    /// 取消订阅合集状态变更事件。
    /// </summary>
    public void Dispose()
    {
        this.profiles.OverviewChanged -= this.OnOverviewChanged;
    }

    /// <summary>
    /// 绘制合集管理视图。
    /// </summary>
    public void Draw()
    {
        if (!this.profiles.IsEnabled)
        {
            this.DrawEnablePrompt();
            return;
        }

        var overview = this.GetOverview();
        this.EnsureSelection(overview);

        using var id = ImRaii.PushId("XlPresetManagerWidget"u8);
        this.DrawTitle(overview);

        var selected = overview.Presets.FirstOrDefault(p => p.GUID == this.selectedPresetGuid);

        if (selected == null)
        {
            InstallerWidgets.EmptyState(FontAwesomeIcon.LayerGroup, "还没有插件合集", "合集可以一次启用或禁用一组插件，点击右上角“新建合集”开始");
        }
        else
        {
            var gap       = 14f * InstallerTheme.Scale;
            var avail     = ImGui.GetContentRegionAvail();
            var listWidth = Math.Clamp(avail.X * 0.3f, 170f * InstallerTheme.Scale, 260f * InstallerTheme.Scale);

            using (var list = ImRaii.Child("##PresetListPane"u8, new Vector2(listWidth, avail.Y), false))
            {
                if (list)
                    this.DrawPresetList(overview);
            }

            ImGui.SameLine(0f, gap);

            using (var detail = ImRaii.Child
                       ("##PresetDetailPane"u8, new Vector2(-1, avail.Y), false, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse))
            {
                if (detail)
                    this.DrawPresetDetail(overview, selected);
            }
        }

        this.DrawImportModal();
        this.DrawDeleteConfirmModal();
    }

    /// <summary>
    /// 重置筛选与编辑状态。
    /// </summary>
    public void Reset()
    {
        this.selectedPresetGuid      = null;
        this.lastSyncedNameGuid      = null;
        this.presetNameEdit          = string.Empty;
        this.pluginSearch            = string.Empty;
        this.onlyShowEnabled         = false;
        this.onlyShowInPreset        = false;
        this.importCodeInput         = string.Empty;
        this.importError             = string.Empty;
        this.pendingDeletePresetGuid = null;
        this.pendingDeletePresetName = string.Empty;
        this.overviewDirty           = true;
        this.installedPluginsDirty   = true;
    }

    private static void Notify(string message, string title, NotificationType type) =>
        Service<NotificationManager>.GetNullable()?.AddNotification(message, title, type);

    private void OnOverviewChanged()
    {
        this.overviewDirty         = true;
        this.installedPluginsDirty = true;
    }

    private void Report(CommandResult result)
    {
        if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
            this.showError(result.ErrorMessage);
    }

    private void SelectCreated(CommandResult<Guid> result)
    {
        if (!result.Success)
        {
            if (!string.IsNullOrEmpty(result.ErrorMessage))
                this.showError(result.ErrorMessage);
            return;
        }

        this.selectedPresetGuid = result.Value;
        this.lastSyncedNameGuid = null;
        this.overviewDirty      = true;
    }

    private void DrawEnablePrompt()
    {
        if (InstallerWidgets.EmptyState(FontAwesomeIcon.LayerGroup, "插件合集", "按场景分组插件，一次切换，也可以分享给他人", "启用插件合集"))
        {
            this.profiles.SetEnabled(true);
            this.overviewDirty         = true;
            this.installedPluginsDirty = true;
        }
    }

    private PresetOverview GetOverview()
    {
        if (this.cachedOverview == null || this.overviewDirty)
        {
            this.overviewDirty  = false;
            this.cachedOverview = this.profiles.GetOverview();
        }

        return this.cachedOverview;
    }

    private IReadOnlyList<PresetInstalledPlugin> GetInstalledPlugins()
    {
        if (this.cachedInstalledPlugins == null || this.installedPluginsDirty)
        {
            this.installedPluginsDirty  = false;
            this.cachedInstalledPlugins = this.profiles.GetInstalledPlugins();
        }

        return this.cachedInstalledPlugins;
    }

    private void EnsureSelection(PresetOverview overview)
    {
        if (overview.Presets.Count == 0)
        {
            this.selectedPresetGuid = null;
            this.lastSyncedNameGuid = null;
            this.presetNameEdit     = string.Empty;
            return;
        }

        if (this.selectedPresetGuid == null || overview.Presets.All(p => p.GUID != this.selectedPresetGuid))
        {
            var first = overview.Presets[0];
            this.selectedPresetGuid = first.GUID;
            this.lastSyncedNameGuid = first.GUID;
            this.presetNameEdit     = first.Name;
        }
    }

    private void SelectPreset(PresetOverview overview, PresetItem preset)
    {
        if (this.selectedPresetGuid is { } oldGuid &&
            oldGuid                 != preset.GUID &&
            this.lastSyncedNameGuid == oldGuid)
        {
            var oldPreset = overview.Presets.FirstOrDefault(p => p.GUID == oldGuid);

            if (oldPreset != null)
            {
                var trimmed = this.presetNameEdit.Trim();

                if (trimmed.Length > 0 && !string.Equals(trimmed, oldPreset.Name, StringComparison.Ordinal))
                {
                    this.Report(this.profiles.Rename(oldGuid, trimmed));
                    this.overviewDirty = true;
                }
            }
        }

        this.selectedPresetGuid = preset.GUID;
        this.lastSyncedNameGuid = preset.GUID;
        this.presetNameEdit     = preset.Name;
    }

    private void DrawTitle(PresetOverview overview)
    {
        const string createLabel   = "新建合集";
        const string createPopupId = "##create_preset";
        var          start         = ImGui.GetCursorScreenPos();
        var          x             = start.X + ImGui.GetContentRegionAvail().X - InstallerWidgets.GetButtonWidth(createLabel, FontAwesomeIcon.Plus);

        ImGui.SetCursorScreenPos(new Vector2(x, start.Y));
        if (InstallerWidgets.Button("##create", createLabel, icon: FontAwesomeIcon.Plus, enabled: !overview.IsBusy))
            ImGui.OpenPopup(createPopupId);

        var popupPos = new Vector2(ImGui.GetItemRectMax().X,                  ImGui.GetItemRectMax().Y + (4f * InstallerTheme.Scale));
        ImGui.SetNextWindowPos(popupPos, ImGuiCond.Appearing, new Vector2(1f, 0f));

        using (InstallerWidgets.PushMenuStyle())
        using (var popup = ImRaii.Popup(createPopupId))
        {
            if (popup)
            {
                if (ImGui.MenuItem("空白合集"))
                    this.SelectCreated(this.profiles.CreateBlank());
                if (ImGui.MenuItem("使用当前已启用的插件"))
                    this.SelectCreated(this.profiles.CreateFromCurrentlyEnabled());
                ImGui.Separator();

                if (ImGui.MenuItem("导入分享码……"))
                {
                    this.importCodeInput          = string.Empty;
                    this.importError              = string.Empty;
                    this.openImportModalNextFrame = true;
                }
            }
        }

        ImGui.SetCursorScreenPos(start);
        var detail = overview.IsBusy ?
                         "正在应用合集" :
                         $"{overview.Presets.Count}";
        InstallerWidgets.PageTitle("插件合集", detail, x - start.X - (8f * InstallerTheme.Scale));
        ImGuiHelpers.ScaledDummy(4f);
    }

    private void DrawPresetList(PresetOverview overview)
    {
        var       scale    = InstallerTheme.Scale;
        var       height   = MathF.Max(InstallerTheme.ByDensity(52f, 42f) * scale, (ImGui.GetTextLineHeight() * 2f) + (8f * scale));
        var       drawList = ImGui.GetWindowDrawList();
        using var spacing  = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, ImGuiHelpers.ScaledVector2(0f, 2f));

        foreach (var preset in overview.Presets)
        {
            using var id         = ImRaii.PushId(preset.GUID.ToString("N"));
            var       min        = ImGui.GetCursorScreenPos();
            var       width      = ImGui.GetContentRegionAvail().X;
            var       isSelected = preset.GUID == this.selectedPresetGuid;
            var       buttonSize = InstallerWidgets.IconButtonSize;
            var       textRight  = min.X + width - buttonSize - (10f * scale);

            if (ImGui.InvisibleButton("##select", new Vector2(MathF.Max(1f, textRight - min.X), height)))
                this.SelectPreset(overview, preset);

            if (isSelected || ImGui.IsItemHovered())
            {
                drawList.AddRectFilled
                (
                    min,
                    min + new Vector2(width, height),
                    InstallerTheme.U32
                    (
                        isSelected ?
                            InstallerTheme.Selected :
                            InstallerTheme.RowHover
                    ),
                    InstallerTheme.Rounding
                );
            }

            var x       = min.X + (10f    * scale);
            var centerY = min.Y + (height * 0.5f);
            var line1Y  = MathF.Round(centerY - ImGui.GetTextLineHeight() - scale);
            var line2Y  = MathF.Round(centerY + (2f * scale));
            var autoWidth = preset.AutoApplyForCharacters ?
                                22f * InstallerTheme.GlyphScale :
                                0f;
            var name = InstallerText.Fit(preset.Name, textRight - x - autoWidth);
            drawList.AddText(new Vector2(x, line1Y), InstallerTheme.U32(InstallerTheme.Text), name.Text ?? string.Empty);

            if (preset.AutoApplyForCharacters)
            {
                InstallerWidgets.DrawIcon
                (
                    drawList,
                    FontAwesomeIcon.UserCheck,
                    new Vector2(x + name.Width + (14f * InstallerTheme.GlyphScale), line1Y + (ImGui.GetTextLineHeight() * 0.5f)),
                    InstallerTheme.TextMuted,
                    0.72f
                );
            }

            var missingText = preset.MissingCount > 0 ?
                                  $"缺少 {preset.MissingCount} 个" :
                                  null;
            var missingWidth = missingText == null ?
                                   0f :
                                   ImGui.CalcTextSize(missingText).X + (8f * scale);
            var summary = InstallerText.Fit($"{preset.MatchingRunningCount}/{preset.DeclaredEnabledCount} 运行中", textRight - x - missingWidth);
            drawList.AddText(new Vector2(x, line2Y), InstallerTheme.U32(InstallerTheme.TextMuted), summary.Text ?? string.Empty);
            if (missingText != null)
                drawList.AddText(new Vector2(x + summary.Width + (8f * scale), line2Y), InstallerTheme.U32(InstallerTheme.Warning), missingText);

            ImGui.SetCursorScreenPos(new Vector2(textRight + (4f * scale), centerY - (buttonSize * 0.5f)));

            if (InstallerWidgets.IconButton("##quick_apply", FontAwesomeIcon.Play, "应用合集", enabled: !overview.IsBusy))
            {
                this.Report(this.profiles.Apply(preset.GUID, exclusive: false));
                this.overviewDirty = true;
            }

            ImGui.SetCursorScreenPos(min);
            ImGui.Dummy(new Vector2(width, height));
        }
    }

    private void DrawPresetDetail(PresetOverview overview, PresetItem preset)
    {
        using var presetId = ImRaii.PushId(preset.GUID.ToString("N"));

        if (this.lastSyncedNameGuid != preset.GUID)
        {
            this.lastSyncedNameGuid = preset.GUID;
            this.presetNameEdit     = preset.Name;
        }

        this.DrawDetailHeader(overview, preset);
        ImGuiHelpers.ScaledDummy(6f);
        this.DrawAutoApplySettings(overview, preset);
        ImGuiHelpers.ScaledDummy(6f);

        if (preset.MissingPlugins.Count > 0)
        {
            this.DrawMissingPluginsSection(overview, preset);
            ImGuiHelpers.ScaledDummy(6f);
        }

        this.DrawPluginSelector(preset);
    }

    private void DrawDetailHeader(PresetOverview overview, PresetItem preset)
    {
        const string applyLabel     = "应用";
        const string exclusiveLabel = "独占应用";
        const string menuId         = "##preset_menu";
        var          gap            = 6f * InstallerTheme.Scale;
        var actionsWidth = InstallerWidgets.GetButtonWidth
                               (applyLabel)                                +
                           InstallerWidgets.GetButtonWidth(exclusiveLabel) +
                           InstallerWidgets.IconButtonSize                 +
                           (gap * 3f);

        ImGui.SetNextItemWidth(MathF.Max(80f * InstallerTheme.Scale, ImGui.GetContentRegionAvail().X - actionsWidth));
        bool enterPressed;
        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
            enterPressed = ImGui.InputText("##PresetNameInput"u8, ref this.presetNameEdit, 255, ImGuiInputTextFlags.EnterReturnsTrue);

        if (enterPressed || ImGui.IsItemDeactivatedAfterEdit())
        {
            var trimmed = this.presetNameEdit.Trim();

            if (trimmed.Length > 0 && !string.Equals(trimmed, preset.Name, StringComparison.Ordinal))
            {
                this.Report(this.profiles.Rename(preset.GUID, trimmed));
                this.overviewDirty = true;
            }
            else
            {
                this.presetNameEdit = preset.Name;
            }
        }

        ImGui.SameLine(0f, gap);

        if (InstallerWidgets.Button("##apply", applyLabel, ButtonKind.Primary, enabled: !overview.IsBusy, tooltip: "仅改变合集内插件的状态"))
        {
            this.Report(this.profiles.Apply(preset.GUID, exclusive: false));
            this.overviewDirty = true;
        }

        ImGui.SameLine(0f, gap);
        var canApplyExclusively = preset.InstalledEnabledCount > 0;

        if (InstallerWidgets.Button
            (
                "##apply_exclusive",
                exclusiveLabel,
                enabled: !overview.IsBusy && canApplyExclusively,
                tooltip: canApplyExclusively ?
                             "应用此合集，并禁用其他插件" :
                             "合集中没有可启用的已安装插件"
            ))
        {
            this.Report(this.profiles.Apply(preset.GUID, exclusive: true));
            this.overviewDirty = true;
        }

        ImGui.SameLine(0f, gap);
        if (InstallerWidgets.IconButton("##more", FontAwesomeIcon.EllipsisH, "更多操作"))
            ImGui.OpenPopup(menuId);

        using var style = InstallerWidgets.PushMenuStyle();
        using var menu  = ImRaii.Popup(menuId);
        if (menu)
            this.DrawPresetMenu(overview, preset);
    }

    private void DrawPresetMenu(PresetOverview overview, PresetItem preset)
    {
        if (ImGui.MenuItem("停用合集", false, !overview.IsBusy))
        {
            this.Report(this.profiles.Deactivate(preset.GUID));
            this.overviewDirty = true;
        }

        ImGui.Separator();
        if (ImGui.MenuItem("复制合集"))
            this.SelectCreated(this.profiles.Clone(preset.GUID));

        if (ImGui.MenuItem("复制分享码"))
        {
            var shareResult = this.profiles.ExportShareCode(preset.GUID);
            if (shareResult.Success && !string.IsNullOrEmpty(shareResult.Value))
                InstallerClipboard.Copy(shareResult.Value, "合集分享码");
            else
                this.showError(shareResult.ErrorMessage ?? "无法导出此合集的分享码");
        }

        ImGui.Separator();

        using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.Error))
        {
            if (ImGui.MenuItem("删除合集……"))
            {
                this.pendingDeletePresetGuid    = preset.GUID;
                this.pendingDeletePresetName    = preset.Name;
                this.openDeleteConfirmNextFrame = true;
            }
        }
    }

    private void DrawAutoApplySettings(PresetOverview overview, PresetItem preset)
    {
        if (InstallerWidgets.ToggleRow("##auto_apply", "登录指定角色时自动应用", preset.AutoApplyForCharacters))
        {
            this.Report(this.profiles.SetCharacterAutoApply(preset.GUID, !preset.AutoApplyForCharacters));
            this.overviewDirty = true;
        }

        if (!preset.AutoApplyForCharacters)
            return;

        using var indent          = ImRaii.PushIndent(InstallerWidgets.ToggleWidth + (10f * InstallerTheme.Scale), false);
        ulong?    removeCharacter = null;

        foreach (var (contentId, name) in preset.EnabledCharacters)
        {
            using var id = ImRaii.PushId(contentId.ToString());
            if (InstallerWidgets.IconButton("##remove", FontAwesomeIcon.Times, "移除角色", InstallerTheme.TextMuted))
                removeCharacter = contentId;
            ImGui.SameLine(0f, 4f * InstallerTheme.Scale);
            InstallerWidgets.InlineText
            (
                string.IsNullOrWhiteSpace(name) ?
                    contentId.ToString() :
                    name,
                InstallerTheme.TextSecondary
            );
        }

        if (removeCharacter is { } removed)
        {
            this.Report(this.profiles.RemoveCharacter(preset.GUID, removed));
            this.overviewDirty = true;
        }

        if (overview.CurrentCharacterContentID == 0 || string.IsNullOrEmpty(overview.CurrentCharacterName))
        {
            ImGui.TextColored(InstallerTheme.TextMuted, "登录角色后可在此添加");
        }
        else if (preset.EnabledCharacters.All(c => c.ContentID != overview.CurrentCharacterContentID) &&
                 InstallerWidgets.Button("##add_character", $"添加 {overview.CurrentCharacterName}", ButtonKind.Ghost, FontAwesomeIcon.Plus))
        {
            this.Report
            (
                this.profiles.AddCharacter
                (
                    preset.GUID,
                    overview.CurrentCharacterName,
                    overview.CurrentCharacterContentID,
                    overview.CurrentCharacterServerName ?? string.Empty
                )
            );
            this.overviewDirty = true;
        }

        ImGui.TextColoredWrapped(InstallerTheme.TextMuted, "登录其他角色时，此合集中已启用的插件会自动停用。");
    }

    private void DrawPluginSelector(PresetItem preset)
    {
        var scale       = InstallerTheme.Scale;
        var gap         = 6f * scale;
        var searchWidth = ImGui.GetContentRegionAvail().X - (InstallerWidgets.IconButtonSize * 2f) - (gap * 2f);
        InstallerWidgets.SearchBox("##PresetPluginSearch", "搜索已安装插件", ref this.pluginSearch, searchWidth);

        ImGui.SameLine(0f, gap);
        if (InstallerWidgets.IconButton("##only_in_preset", FontAwesomeIcon.LayerGroup, "仅显示合集内的插件", selected: this.onlyShowInPreset, filled: true))
            this.onlyShowInPreset = !this.onlyShowInPreset;

        ImGui.SameLine(0f, gap);
        if (InstallerWidgets.IconButton("##only_enabled", FontAwesomeIcon.PowerOff, "仅显示已启用的插件", selected: this.onlyShowEnabled, filled: true))
            this.onlyShowEnabled = !this.onlyShowEnabled;

        var rows = this.FilterInstalledPlugins(preset);
        ImGuiHelpers.ScaledDummy(2f);

        using var child = ImRaii.Child("##PresetPluginSelectorList"u8, new Vector2(-1, -1), false);
        if (!child)
            return;

        if (rows.Count == 0)
        {
            InstallerWidgets.EmptyState
            (
                FontAwesomeIcon.Search,
                "没有符合条件的插件",
                this.onlyShowInPreset ?
                    "取消“仅显示合集内的插件”，即可添加插件" :
                    null
            );
            return;
        }

        this.DrawPluginSelectorRows(preset, rows);
    }

    private List<(PresetInstalledPlugin Plugin, PresetPluginItem? Entry)> FilterInstalledPlugins(PresetItem preset)
    {
        var installedPlugins = this.GetInstalledPlugins();
        var search           = this.pluginSearch.Trim();
        var entriesById      = new Dictionary<Guid, PresetPluginItem>(preset.Plugins.Count);
        foreach (var entry in preset.Plugins)
            entriesById.TryAdd(entry.WorkingPluginID, entry);

        var rows = new List<(PresetInstalledPlugin Plugin, PresetPluginItem? Entry)>(installedPlugins.Count);

        foreach (var plugin in installedPlugins)
        {
            if (search.Length > 0                                                         &&
                !plugin.DisplayName.Contains(search, StringComparison.OrdinalIgnoreCase)  &&
                !plugin.InternalName.Contains(search, StringComparison.OrdinalIgnoreCase) &&
                !plugin.Author.Contains(search, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            entriesById.TryGetValue(plugin.WorkingPluginID, out var entry);
            if ((this.onlyShowEnabled && !plugin.IsLoaded && !plugin.IsWanted) || (this.onlyShowInPreset && entry == null))
                continue;

            rows.Add((plugin, entry));
        }

        return rows;
    }

    private void DrawPluginSelectorRows(PresetItem preset, List<(PresetInstalledPlugin Plugin, PresetPluginItem? Entry)> rows)
    {
        var scale     = InstallerTheme.Scale;
        var width     = ImGui.GetContentRegionAvail().X;
        var targetX   = width                        - (70f * scale);
        var stateX    = targetX                      - (76f * scale);
        var nameX     = InstallerTheme.ControlHeight + (10f * scale);
        var rowHeight = MathF.Max(InstallerTheme.ByDensity(36f, 28f) * scale, InstallerTheme.ControlHeight);
        var drawList  = ImGui.GetWindowDrawList();

        var header = ImGui.GetCursorScreenPos();
        drawList.AddText(header + new Vector2(nameX,   0f), InstallerTheme.U32(InstallerTheme.TextMuted), "加入合集");
        drawList.AddText(header + new Vector2(stateX,  0f), InstallerTheme.U32(InstallerTheme.TextMuted), "当前");
        drawList.AddText(header + new Vector2(targetX, 0f), InstallerTheme.U32(InstallerTheme.TextMuted), "应用后");
        ImGui.Dummy(new Vector2(width, ImGui.GetTextLineHeight()));

        using var spacing = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, Vector2.Zero);
        using var colors  = InstallerWidgets.PushInputColors();

        foreach (var (plugin, entry) in rows)
        {
            using var id = ImRaii.PushId
            (
                plugin.WorkingPluginID != Guid.Empty ?
                    plugin.WorkingPluginID.ToString("N") :
                    plugin.InternalName
            );
            var min   = ImGui.GetCursorScreenPos();
            var max   = min   + new Vector2(width, rowHeight);
            var textY = min.Y + ((rowHeight - ImGui.GetTextLineHeight()) * 0.5f);
            if (ImGui.IsWindowHovered() && ImGui.IsMouseHoveringRect(min, max))
                drawList.AddRectFilled(min, max, InstallerTheme.U32(InstallerTheme.RowHover), InstallerTheme.Rounding);

            ImGui.SetCursorScreenPos(min + new Vector2(4f * scale, (rowHeight - ImGui.GetFrameHeight()) * 0.5f));
            var inPreset = entry != null;

            if (ImGui.Checkbox("##in_preset"u8, ref inPreset))
            {
                if (inPreset)
                    this.Report(this.profiles.SetPluginState(preset.GUID, plugin.WorkingPluginID, plugin.InternalName, enabled: true));
                else
                    this.Report(this.profiles.RemovePlugin(preset.GUID, plugin.WorkingPluginID, plugin.InternalName));
                this.overviewDirty = true;
            }

            var name = InstallerText.Fit
            (
                plugin.IsDev ?
                    $"{plugin.DisplayName}（本地）" :
                    plugin.DisplayName,
                stateX - nameX - (8f * scale)
            );
            drawList.AddText
            (
                new Vector2(min.X + nameX, textY),
                InstallerTheme.U32
                (
                    entry != null ?
                        InstallerTheme.Text :
                        InstallerTheme.TextSecondary
                ),
                name.Text ?? string.Empty
            );

            var (stateText, stateColor) = plugin switch
            {
                { IsLoaded: true } => ("运行中", InstallerTheme.Success),
                { IsWanted: true } => ("等待启用", InstallerTheme.Warning),
                _                  => ("已禁用", InstallerTheme.TextMuted),
            };
            drawList.AddText(new Vector2(min.X + stateX, textY), InstallerTheme.U32(stateColor), stateText);

            if (entry != null)
            {
                ImGui.SetCursorScreenPos(new Vector2(min.X + targetX, min.Y + ((rowHeight - InstallerTheme.ControlHeight) * 0.5f)));

                if (InstallerWidgets.Toggle
                    (
                        "##target",
                        entry.TargetEnabled,
                        tooltip: entry.TargetEnabled ?
                                     "应用合集时启用" :
                                     "应用合集时禁用"
                    ))
                {
                    this.Report(this.profiles.SetPluginState(preset.GUID, plugin.WorkingPluginID, plugin.InternalName, !entry.TargetEnabled));
                    this.overviewDirty = true;
                }
            }

            ImGui.SetCursorScreenPos(min);
            ImGui.Dummy(max - min);
        }
    }

    private void DrawMissingPluginsSection(PresetOverview overview, PresetItem preset)
    {
        var selectedSources = this.ResolveMissingSources(preset);
        var scale           = InstallerTheme.Scale;
        var installLabel = selectedSources.Count > 0 ?
                               $"安装 {selectedSources.Count} 个" :
                               "安装";

        if (InstallerWidgets.Notice
            (
                "##missing",
                NoticeTone.Warning,
                $"缺少 {preset.MissingPlugins.Count} 个插件",
                new NoticeAction(installLabel, selectedSources.Count > 0 && !overview.IsBusy)
            ) ==
            0)
        {
            this.Report(this.profiles.InstallMissingPlugins(preset.GUID, selectedSources));
            this.overviewDirty = true;
        }

        var       rowHeight = InstallerTheme.ControlHeight + (4f * scale);
        var       height    = MathF.Min(preset.MissingPlugins.Count * rowHeight, MathF.Max(rowHeight * 2f, ImGui.GetContentRegionAvail().Y * 0.35f));
        using var spacing   = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, Vector2.Zero);
        using var list      = ImRaii.Child("##MissingPluginsScroll"u8, new Vector2(-1, height), false);
        if (!list)
            return;

        foreach (var missing in preset.MissingPlugins)
        {
            using var id          = ImRaii.PushId(missing.InternalName);
            var       start       = ImGui.GetCursorScreenPos();
            var       width       = ImGui.GetContentRegionAvail().X;
            var       sourceWidth = MathF.Min(220f * scale, width * 0.5f);
            var       sourceX     = width - sourceWidth;

            ImGui.SetCursorScreenPos(start + new Vector2(10f * scale, 0f));
            var name = InstallerText.Fit
            (
                missing.TargetEnabled ?
                    missing.InternalName :
                    $"{missing.InternalName}（应用后禁用）",
                sourceX - (18f * scale)
            );
            InstallerWidgets.InlineText(name.Text ?? string.Empty, InstallerTheme.TextSecondary);

            ImGui.SetCursorScreenPos(start + new Vector2(sourceX, 0f));
            DrawMissingSource(missing, selectedSources, sourceWidth);
            ImGui.SetCursorScreenPos(start);
            ImGui.Dummy(new Vector2(width, rowHeight));
        }
    }

    private static string FormatCandidate(MissingPluginCandidate candidate) =>
        string.IsNullOrEmpty(candidate.Version) ?
            candidate.RepoDisplayName :
            $"{candidate.RepoDisplayName}  {candidate.Version}";

    private static void DrawMissingSource(MissingPresetPlugin missing, Dictionary<string, string> selectedSources, float width)
    {
        if (missing.Candidates.Count == 0)
        {
            InstallerWidgets.InlineText("没有可用来源", InstallerTheme.TextMuted);
            return;
        }

        if (missing.Candidates.Count == 1)
        {
            InstallerWidgets.InlineText(InstallerText.Fit(FormatCandidate(missing.Candidates[0]), width).Text ?? string.Empty, InstallerTheme.TextMuted);
            return;
        }

        selectedSources.TryGetValue(missing.InternalName, out var currentKey);
        var current = missing.Candidates.FirstOrDefault(c => string.Equals(c.PluginKey, currentKey, StringComparison.Ordinal));
        ImGui.SetNextItemWidth(width);
        using var padding = InstallerWidgets.PushInputStyle();
        using var colors  = InstallerWidgets.PushInputColors();
        using var combo = ImRaii.Combo
        (
            "##source",
            current == null ?
                "选择来源" :
                FormatCandidate(current)
        );
        if (!combo)
            return;

        foreach (var candidate in missing.Candidates)
        {
            using var id = ImRaii.PushId(candidate.PluginKey);
            if (ImGui.Selectable(FormatCandidate(candidate), candidate == current))
                selectedSources[missing.InternalName] = candidate.PluginKey;
        }
    }

    /// <summary>
    /// 只有一个来源时自动选中；存在多个来源时须由用户选择。
    /// </summary>
    private Dictionary<string, string> ResolveMissingSources(PresetItem preset)
    {
        if (!this.selectedMissingSourcesByPreset.TryGetValue(preset.GUID, out var selectedSources))
        {
            selectedSources                                  = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            this.selectedMissingSourcesByPreset[preset.GUID] = selectedSources;
        }

        foreach (var name in selectedSources.Keys.ToList())
        {
            if (preset.MissingPlugins.All(m => !string.Equals(m.InternalName, name, StringComparison.OrdinalIgnoreCase)))
                selectedSources.Remove(name);
        }

        foreach (var missing in preset.MissingPlugins)
        {
            if (missing.Candidates.Count == 1)
                selectedSources[missing.InternalName] = missing.Candidates[0].PluginKey;
            else if (selectedSources.TryGetValue(missing.InternalName, out var key) &&
                     missing.Candidates.All(c => !string.Equals(c.PluginKey, key, StringComparison.Ordinal)))
                selectedSources.Remove(missing.InternalName);
        }

        return selectedSources;
    }

    private void DrawImportModal()
    {
        if (this.openImportModalNextFrame)
        {
            ImGui.OpenPopup(ImportModalId);
            this.openImportModalNextFrame = false;
        }

        var       open  = true;
        using var modal = ImRaii.PopupModal(ImportModalId, ref open, ImGuiWindowFlags.AlwaysAutoResize);
        if (!modal)
            return;

        var width = 440f * InstallerTheme.Scale;

        if (InstallerWidgets.Button("##paste", "从剪贴板粘贴", icon: FontAwesomeIcon.Paste))
        {
            this.importCodeInput = ImGui.GetClipboardText() ?? string.Empty;
            this.importError     = string.Empty;
        }

        using (InstallerWidgets.PushInputColors())
            ImGui.InputTextMultiline("##ImportCodeInput"u8, ref this.importCodeInput, 65535, new Vector2(width, 120f * InstallerTheme.Scale));

        if (!string.IsNullOrEmpty(this.importError))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
            ImGui.TextColored(InstallerTheme.Error, this.importError);
            ImGui.PopTextWrapPos();
        }

        if (InstallerWidgets.ModalFooter("导入", ButtonKind.Primary, out var cancelled, !string.IsNullOrWhiteSpace(this.importCodeInput)))
        {
            var imported = this.profiles.Import(this.importCodeInput.Trim());

            if (imported.Success)
            {
                this.SelectCreated(imported);
                this.importCodeInput = string.Empty;
                this.importError     = string.Empty;
                Notify("合集导入成功", "导入分享码", NotificationType.Success);
                ImGui.CloseCurrentPopup();
            }
            else
            {
                this.importError = imported.ErrorMessage ?? "分享码无效或不受支持";
            }
        }
        else if (cancelled)
        {
            this.importError = string.Empty;
            ImGui.CloseCurrentPopup();
        }
    }

    private void DrawDeleteConfirmModal()
    {
        if (this.openDeleteConfirmNextFrame)
        {
            ImGui.OpenPopup(DeleteConfirmModalId);
            this.openDeleteConfirmNextFrame = false;
        }

        var       open  = true;
        using var modal = ImRaii.PopupModal(DeleteConfirmModalId, ref open, ImGuiWindowFlags.AlwaysAutoResize);
        if (!modal)
            return;

        var width = 340f * InstallerTheme.Scale;
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
        ImGui.TextUnformatted($"将删除合集“{this.pendingDeletePresetName}”，无法撤销。");
        ImGui.PopTextWrapPos();
        ImGui.Dummy(new Vector2(width, 1f));

        var confirmed = InstallerWidgets.ModalFooter("删除合集", ButtonKind.Danger, out var cancelled);

        if (confirmed && this.pendingDeletePresetGuid is { } guid)
        {
            this.selectedMissingSourcesByPreset.Remove(guid);
            this.Report(this.profiles.Delete(guid));

            if (this.selectedPresetGuid == guid)
            {
                this.selectedPresetGuid = null;
                this.lastSyncedNameGuid = null;
            }

            this.overviewDirty = true;
        }

        if (confirmed || cancelled)
        {
            this.pendingDeletePresetGuid = null;
            this.pendingDeletePresetName = string.Empty;
            ImGui.CloseCurrentPopup();
        }
    }
}
