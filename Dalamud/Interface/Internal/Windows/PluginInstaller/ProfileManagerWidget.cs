using System.Collections.Generic;
using System.Linq;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Components;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Views;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller;

/// <summary>
/// 插件合集管理视图（左右分栏，基于 <see cref="PluginInstallerBackend"/> 新合集接口）。
/// </summary>
internal sealed class ProfileManagerWidget : IDisposable
{
    private const string ImportModalId = "导入合集分享码###XlImportPresetModal";
    private const string DeleteConfirmModalId = "确认删除合集###XlDeletePresetConfirmModal";

    private readonly PluginInstallerBackend backend;
    private readonly Action<string> showError;
    private readonly Dictionary<Guid, Dictionary<string, string>> selectedMissingSourcesByPreset = [];

    private PresetOverviewDto? cachedOverview;
    private IReadOnlyList<PresetInstalledPluginDto>? cachedInstalledPlugins;
    private volatile bool overviewDirty = true;
    private volatile bool installedPluginsDirty = true;

    private Guid? selectedPresetGuid;
    private Guid? lastSyncedNameGuid;
    private string presetNameEdit = string.Empty;

    private string pluginSearch = string.Empty;
    private bool onlyShowEnabled;
    private bool onlyShowInPreset;

    private bool openImportModalNextFrame;
    private string importCodeInput = string.Empty;
    private string importError = string.Empty;

    private Guid? pendingDeletePresetGuid;
    private string pendingDeletePresetName = string.Empty;
    private bool openDeleteConfirmNextFrame;

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileManagerWidget"/> class.
    /// </summary>
    /// <param name="backend">插件安装器后端协调器。</param>
    /// <param name="showError">错误提示回调。</param>
    public ProfileManagerWidget(PluginInstallerBackend backend, Action<string> showError)
    {
        this.backend = backend ?? throw new ArgumentNullException(nameof(backend));
        this.showError = showError ?? throw new ArgumentNullException(nameof(showError));
        this.backend.StateChanged += this.OnBackendStateChanged;
    }

    /// <summary>
    /// 取消订阅后端状态变更事件。
    /// </summary>
    public void Dispose()
    {
        this.backend.StateChanged -= this.OnBackendStateChanged;
    }

    /// <summary>
    /// 绘制合集管理视图。
    /// </summary>
    public void Draw()
    {
        if (!this.backend.GetProfilesEnabled())
        {
            this.DrawEnablePrompt();
            return;
        }

        var scale = ImGuiHelpers.GlobalScale;
        var overview = this.GetOverview();

        this.EnsureSelection(overview);

        using var id = ImRaii.PushId("XlPresetManagerWidget"u8);

        this.DrawToolbar(overview, scale);
        ImGui.Separator();
        ImGuiHelpers.ScaledDummy(4f);

        var avail = ImGui.GetContentRegionAvail();
        var leftWidth = Math.Clamp(avail.X * 0.30f, 220f * scale, 320f * scale);

        using (var leftPane = ImRaii.Child("##PresetListPane"u8, new Vector2(leftWidth, avail.Y), true))
        {
            if (leftPane)
                this.DrawPresetList(overview, scale);
        }

        ImGui.SameLine();

        using (var rightPane = ImRaii.Child("##PresetDetailPane"u8, ImGui.GetContentRegionAvail(), true))
        {
            if (rightPane)
            {
                var selected = overview.Presets.FirstOrDefault(p => p.Guid == this.selectedPresetGuid);
                if (selected == null)
                    DrawEmptyDetail();
                else
                    this.DrawPresetDetail(overview, selected, scale);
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
        this.selectedPresetGuid = null;
        this.lastSyncedNameGuid = null;
        this.presetNameEdit = string.Empty;
        this.pluginSearch = string.Empty;
        this.onlyShowEnabled = false;
        this.onlyShowInPreset = false;
        this.importCodeInput = string.Empty;
        this.importError = string.Empty;
        this.pendingDeletePresetGuid = null;
        this.pendingDeletePresetName = string.Empty;
        this.overviewDirty = true;
        this.installedPluginsDirty = true;
    }

    private static void DrawEmptyDetail()
    {
        ImGuiHelpers.ScaledDummy(48f);
        using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
        {
            ImGuiHelpers.CenteredText("选择一个合集以查看或编辑");
        }
    }

    private static void Notify(string message, string title, NotificationType type) =>
        Service<NotificationManager>.GetNullable()?.AddNotification(message, title, type);

    private void OnBackendStateChanged()
    {
        this.overviewDirty = true;
        this.installedPluginsDirty = true;
    }

    private void DrawEnablePrompt()
    {
        ImGuiHelpers.ScaledDummy(60);
        ImGuiHelpers.CenteredText("使用插件合集分组管理、切换和分享插件。");
        ImGuiHelpers.ScaledDummy(20);

        var buttonWidth = ImGui.GetWindowWidth() / 3f;
        ImGuiHelpers.CenterCursorFor((int)buttonWidth);

        if (ImGui.Button("启用插件合集", new Vector2(buttonWidth, 40f * ImGuiHelpers.GlobalScale)))
        {
            this.backend.SetProfilesEnabled(true);
            this.overviewDirty = true;
            this.installedPluginsDirty = true;
        }
    }

    private PresetOverviewDto GetOverview()
    {
        if (this.cachedOverview == null || this.overviewDirty)
        {
            this.overviewDirty = false;
            this.cachedOverview = this.backend.GetPresetOverview();
        }

        return this.cachedOverview;
    }

    private IReadOnlyList<PresetInstalledPluginDto> GetInstalledPlugins()
    {
        if (this.cachedInstalledPlugins == null || this.installedPluginsDirty)
        {
            this.installedPluginsDirty = false;
            this.cachedInstalledPlugins = this.backend.GetInstalledPluginsForPresets();
        }

        return this.cachedInstalledPlugins;
    }

    private void EnsureSelection(PresetOverviewDto overview)
    {
        if (overview.Presets.Count == 0)
        {
            this.selectedPresetGuid = null;
            this.lastSyncedNameGuid = null;
            this.presetNameEdit = string.Empty;
            return;
        }

        if (this.selectedPresetGuid == null || overview.Presets.All(p => p.Guid != this.selectedPresetGuid))
        {
            var first = overview.Presets[0];
            this.selectedPresetGuid = first.Guid;
            this.lastSyncedNameGuid = first.Guid;
            this.presetNameEdit = first.Name;
        }
    }

    private void SelectPreset(PresetOverviewDto overview, PresetItemDto preset)
    {
        if (this.selectedPresetGuid is { } oldGuid &&
            oldGuid != preset.Guid &&
            this.lastSyncedNameGuid == oldGuid)
        {
            var oldPreset = overview.Presets.FirstOrDefault(p => p.Guid == oldGuid);
            if (oldPreset != null)
            {
                var trimmed = this.presetNameEdit.Trim();
                if (trimmed.Length > 0 && !string.Equals(trimmed, oldPreset.Name, StringComparison.Ordinal))
                {
                    this.backend.RenameProfile(oldGuid, trimmed, this.showError);
                    this.overviewDirty = true;
                }
            }
        }

        this.selectedPresetGuid = preset.Guid;
        this.lastSyncedNameGuid = preset.Guid;
        this.presetNameEdit = preset.Name;
    }

    private void DrawToolbar(PresetOverviewDto overview, float scale)
    {
        using (ImRaii.Disabled(overview.IsBusy))
        {
            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Plus, "新建空白合集"))
            {
                var created = this.backend.CreateBlankPreset();
                if (created.HasValue)
                {
                    this.selectedPresetGuid = created.Value;
                    this.lastSyncedNameGuid = null;
                    this.overviewDirty = true;
                }
            }

            ImGui.SameLine();

            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Copy, "从当前已启用创建"))
            {
                var created = this.backend.CreatePresetFromCurrentlyEnabled();
                if (created.HasValue)
                {
                    this.selectedPresetGuid = created.Value;
                    this.lastSyncedNameGuid = null;
                    this.overviewDirty = true;
                }
            }

            ImGui.SameLine();

            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.FileImport, "导入分享码"))
            {
                this.importCodeInput = string.Empty;
                this.importError = string.Empty;
                this.openImportModalNextFrame = true;
            }
        }

        if (overview.IsBusy)
        {
            const string busyText = "正在应用合集……";
            var textWidth = ImGui.CalcTextSize(busyText).X + (8f * scale);
            var targetX = ImGui.GetWindowContentRegionMax().X - textWidth;
            if (targetX > ImGui.GetCursorPosX())
            {
                ImGui.SameLine();
                ImGui.SetCursorPosX(targetX);
            }
            else
            {
                ImGui.SameLine();
            }

            ImGui.TextColored(ImGuiColors.DalamudYellow, busyText);
        }

        ImGuiHelpers.ScaledDummy(2f);
    }

    private void DrawPresetList(PresetOverviewDto overview, float scale)
    {
        if (overview.Presets.Count == 0)
        {
            ImGuiHelpers.ScaledDummy(24f);
            using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
            {
                ImGuiHelpers.CenteredText("尚无合集");
                ImGuiHelpers.CenteredText("点击上方按钮创建");
            }

            return;
        }

        foreach (var preset in overview.Presets)
        {
            using var cardId = ImRaii.PushId(preset.Guid.ToString("N"));
            var isSelected = preset.Guid == this.selectedPresetGuid;
            var cardHeight = ImGui.GetFrameHeightWithSpacing() + ImGui.GetTextLineHeight() + (ImGui.GetStyle().WindowPadding.Y * 2f) + (2f * scale);

            var bgColor = isSelected
                ? ImGuiColors.TankBlue.WithAlpha(0.28f)
                : ImGuiColors.DalamudGrey.WithAlpha(0.10f);

            using (ImRaii.PushColor(ImGuiCol.ChildBg, bgColor))
            using (var card = ImRaii.Child("##PresetCard"u8, new Vector2(-1, cardHeight), true, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse))
            {
                if (card)
                {
                    const string applyLabel = "应用";
                    var applyBtnWidth = ImGui.CalcTextSize(applyLabel).X + (ImGui.GetStyle().FramePadding.X * 2f);
                    var topRowStart = ImGui.GetCursorPos();
                    var topRowAvail = ImGui.GetContentRegionAvail().X;
                    var titleWidth = MathF.Max(60f * scale, topRowAvail - applyBtnWidth - (8f * scale));

                    // 可点击区域选择卡片
                    if (ImGui.Selectable(
                            $"##selectPreset_{preset.Guid:N}",
                            isSelected,
                            ImGuiSelectableFlags.None,
                            new Vector2(titleWidth, ImGui.GetFrameHeight())))
                    {
                        this.SelectPreset(overview, preset);
                    }

                    ImGui.SetCursorPos(new Vector2(topRowStart.X + (2f * scale), topRowStart.Y + ((ImGui.GetFrameHeight() - ImGui.GetTextLineHeight()) * 0.5f)));
                    ImGui.TextUnformatted(preset.Name);

                    if (preset.AutoApplyForCharacters)
                    {
                        ImGui.SameLine(0, 4f * scale);
                        using (ImRaii.PushFont(InterfaceManager.IconFont))
                        using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey2))
                        {
                            ImGui.TextUnformatted(FontAwesomeIcon.Users.ToIconString());
                        }

                        if (ImGui.IsItemHovered())
                            ImGui.SetTooltip("登录指定角色时自动应用");
                    }

                    ImGui.SetCursorPos(new Vector2(topRowStart.X + topRowAvail - applyBtnWidth, topRowStart.Y));
                    using (ImRaii.Disabled(overview.IsBusy))
                    {
                        if (ImGui.Button($"{applyLabel}##quickApply"))
                        {
                            this.backend.ApplyPreset(preset.Guid, exclusive: false, this.showError);
                            this.overviewDirty = true;
                        }
                    }

                    // 第二行：统计与缺失角标
                    ImGui.SetCursorPos(new Vector2(topRowStart.X + (2f * scale), topRowStart.Y + ImGui.GetFrameHeightWithSpacing()));
                    ImGui.TextColored(
                        ImGuiColors.DalamudGrey2,
                        $"{preset.DeclaredCount} 个插件 · 运行中 {preset.MatchingRunningCount}/{preset.DeclaredEnabledCount}");

                    if (preset.MissingCount > 0)
                    {
                        ImGui.SameLine(0, 6f * scale);
                        ImGui.TextColored(ImGuiColors.DalamudOrange, $"缺 {preset.MissingCount}");
                    }
                }
            }

            ImGuiHelpers.ScaledDummy(2f);
        }
    }

    private void DrawPresetDetail(PresetOverviewDto overview, PresetItemDto preset, float scale)
    {
        using var presetId = ImRaii.PushId(preset.Guid.ToString("N"));

        if (this.lastSyncedNameGuid != preset.Guid)
        {
            this.lastSyncedNameGuid = preset.Guid;
            this.presetNameEdit = preset.Name;
        }

        // 头部
        this.DrawDetailHeader(overview, preset, scale);
        ImGuiHelpers.ScaledDummy(4f);

        // 自动应用设置（可折叠）
        this.DrawAutoApplySettings(overview, preset, scale);
        ImGuiHelpers.ScaledDummy(4f);

        // 剩余空间分配：有缺失插件时为缺失区块留出底部高度
        var missingSectionHeight = preset.MissingPlugins.Count > 0
            ? MathF.Min(210f * scale, MathF.Max(130f * scale, ImGui.GetContentRegionAvail().Y * 0.36f))
            : 0f;

        var selectorHeight = missingSectionHeight > 0f
            ? MathF.Max(140f * scale, ImGui.GetContentRegionAvail().Y - missingSectionHeight - (8f * scale))
            : ImGui.GetContentRegionAvail().Y;

        this.DrawPluginSelector(preset, selectorHeight, scale);

        if (preset.MissingPlugins.Count > 0)
        {
            ImGuiHelpers.ScaledDummy(4f);
            this.DrawMissingPluginsSection(overview, preset, missingSectionHeight, scale);
        }
    }

    private void DrawDetailHeader(PresetOverviewDto overview, PresetItemDto preset, float scale)
    {
        var nameWidth = Math.Clamp(ImGui.GetContentRegionAvail().X * 0.42f, 150f * scale, 320f * scale);
        ImGui.SetNextItemWidth(nameWidth);
        var enterPressed = ImGui.InputText("##PresetNameInput"u8, ref this.presetNameEdit, 255, ImGuiInputTextFlags.EnterReturnsTrue);
        var deactivated = ImGui.IsItemDeactivatedAfterEdit();
        if (enterPressed || deactivated)
        {
            var trimmed = this.presetNameEdit.Trim();
            if (trimmed.Length > 0 && !string.Equals(trimmed, preset.Name, StringComparison.Ordinal))
            {
                this.backend.RenameProfile(preset.Guid, trimmed, this.showError);
                this.overviewDirty = true;
            }
            else
            {
                this.presetNameEdit = preset.Name;
            }
        }

        ImGui.SameLine();
        using (ImRaii.Disabled(overview.IsBusy))
        {
            using (ImRaii.PushColor(ImGuiCol.Button, ImGuiColors.TankBlue.WithAlpha(0.75f)))
            using (ImRaii.PushColor(ImGuiCol.ButtonHovered, ImGuiColors.TankBlue.WithAlpha(0.9f)))
            using (ImRaii.PushColor(ImGuiCol.ButtonActive, ImGuiColors.TankBlue))
            {
                if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Play, "应用合集"))
                {
                    this.backend.ApplyPreset(preset.Guid, exclusive: false, this.showError);
                    this.overviewDirty = true;
                }
            }
        }

        if (ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled))
            ImGui.SetTooltip("仅变更合集内插件状态");

        ImGui.SameLine();
        var cannotExclusive = preset.InstalledEnabledCount == 0;
        using (ImRaii.Disabled(overview.IsBusy || cannotExclusive))
        {
            if (ImGui.Button("独占应用##ExclusiveApply"u8))
            {
                this.backend.ApplyPreset(preset.Guid, exclusive: true, this.showError);
                this.overviewDirty = true;
            }
        }

        if (ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled))
            ImGui.SetTooltip(cannotExclusive ? "合集中没有可启用的已安装插件" : "应用此合集并禁用其他插件");

        // 行内辅助操作：停用合集、复制、导出分享码、删除
        using (ImRaii.Disabled(overview.IsBusy))
        {
            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Stop, "停用合集"))
            {
                this.backend.DeactivatePreset(preset.Guid, this.showError);
                this.overviewDirty = true;
            }
        }

        ImGui.SameLine();
        if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Copy, "复制"))
        {
            var cloned = this.backend.CloneProfile(preset.Guid, this.showError);
            if (cloned.HasValue)
            {
                this.selectedPresetGuid = cloned.Value;
                this.lastSyncedNameGuid = null;
                this.overviewDirty = true;
            }
        }

        ImGui.SameLine();
        if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.FileExport, "导出分享码"))
        {
            var shareCode = this.backend.ExportProfileShareCode(preset.Guid);
            if (!string.IsNullOrEmpty(shareCode))
                InstallerClipboard.Copy(shareCode, "合集分享码");
            else
                this.showError("无法导出此合集的分享码");
        }

        ImGui.SameLine();
        using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudRed))
        {
            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Trash, "删除"))
            {
                this.pendingDeletePresetGuid = preset.Guid;
                this.pendingDeletePresetName = preset.Name;
                this.openDeleteConfirmNextFrame = true;
            }
        }

        ImGui.Separator();
    }

    private void DrawAutoApplySettings(PresetOverviewDto overview, PresetItemDto preset, float scale)
    {
        if (!ImGui.CollapsingHeader("自动应用设置##AutoApplyHeader"u8))
            return;

        ImGui.Indent(8f * scale);

        var autoApplyForChars = preset.AutoApplyForCharacters;
        if (ImGui.Checkbox("登录以下角色时自动应用##AutoApplyForCharsToggle"u8, ref autoApplyForChars))
        {
            this.backend.SetProfileCharacterAutoApply(preset.Guid, autoApplyForChars, this.showError);
            this.overviewDirty = true;
        }

        if (preset.AutoApplyForCharacters)
        {
            if (preset.EnabledCharacters.Count == 0)
            {
                ImGui.TextColoredWrapped(
                    ImGuiColors.DalamudGrey,
                    "尚未添加角色");
            }
            else
            {
                ulong? removeCid = null;
                foreach (var (cid, name) in preset.EnabledCharacters)
                {
                    using var charId = ImRaii.PushId(cid.ToString());
                    if (ImGuiComponents.IconButton("##removeCharBtn", FontAwesomeIcon.Trash))
                        removeCid = cid;

                    if (ImGui.IsItemHovered())
                        ImGui.SetTooltip("移除角色");

                    ImGui.SameLine();
                    ImGui.TextUnformatted(string.IsNullOrWhiteSpace(name) ? cid.ToString() : name);
                }

                if (removeCid.HasValue)
                {
                    this.backend.RemoveProfileCharacter(preset.Guid, removeCid.Value, this.showError);
                    this.overviewDirty = true;
                }
            }

            if (overview.CurrentCharacterContentId != 0 && !string.IsNullOrEmpty(overview.CurrentCharacterName))
            {
                var alreadyAdded = preset.EnabledCharacters.Any(c => c.ContentId == overview.CurrentCharacterContentId);
                using (ImRaii.Disabled(alreadyAdded))
                {
                    if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Plus, $"添加当前角色：{overview.CurrentCharacterName}"))
                    {
                        this.backend.AddProfileCharacter(
                            preset.Guid,
                            overview.CurrentCharacterName,
                            overview.CurrentCharacterContentId,
                            overview.CurrentCharacterServerName ?? string.Empty,
                            this.showError);
                        this.overviewDirty = true;
                    }
                }
            }
            else
            {
                ImGui.TextColored(ImGuiColors.DalamudGrey, "请先登录角色");
            }

            ImGui.TextColoredWrapped(
                ImGuiColors.DalamudGrey,
                "登录其他角色时，将自动停用此合集内已启用的插件。");
        }

        ImGui.Unindent(8f * scale);
        ImGuiHelpers.ScaledDummy(2f);
        ImGui.Separator();
    }

    private void DrawPluginSelector(PresetItemDto preset, float height, float scale)
    {
        ImGui.TextUnformatted("插件清单");
        ImGui.SameLine(0, 10f * scale);
        ImGui.TextColored(ImGuiColors.DalamudGrey, "修改后点击“应用合集”生效");

        // 搜索与过滤
        var enabledFilterWidth = ImGui.CalcTextSize("仅显示已启用").X + ImGui.GetFrameHeight() + (18f * scale);
        var inPresetFilterWidth = ImGui.CalcTextSize("仅显示合集内").X + ImGui.GetFrameHeight() + (18f * scale);
        var searchWidth = MathF.Max(120f * scale, ImGui.GetContentRegionAvail().X - enabledFilterWidth - inPresetFilterWidth - (ImGui.GetStyle().ItemSpacing.X * 2f));

        ImGui.SetNextItemWidth(searchWidth);
        ImGui.InputTextWithHint("##PresetPluginSearch"u8, "搜索已安装插件", ref this.pluginSearch, 256);

        ImGui.SameLine();
        ImGui.Checkbox("仅显示已启用##OnlyEnabled"u8, ref this.onlyShowEnabled);

        ImGui.SameLine();
        ImGui.Checkbox("仅显示合集内##OnlyInPreset"u8, ref this.onlyShowInPreset);

        var installedPlugins = this.GetInstalledPlugins();
        var search = this.pluginSearch.Trim();
        var hasSearch = search.Length > 0;

        var presetEntriesById = new Dictionary<Guid, PresetPluginItemDto>(preset.Plugins.Count);
        foreach (var entry in preset.Plugins)
            presetEntriesById.TryAdd(entry.WorkingPluginId, entry);

        var filteredRows = new List<(PresetInstalledPluginDto Plugin, PresetPluginItemDto? Entry)>(installedPlugins.Count);
        foreach (var plugin in installedPlugins)
        {
            if (hasSearch &&
                !plugin.DisplayName.Contains(search, StringComparison.OrdinalIgnoreCase) &&
                !plugin.InternalName.Contains(search, StringComparison.OrdinalIgnoreCase) &&
                !plugin.Author.Contains(search, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            presetEntriesById.TryGetValue(plugin.WorkingPluginId, out var entry);
            if (this.onlyShowEnabled && !plugin.IsLoaded && !plugin.IsWanted)
                continue;

            if (this.onlyShowInPreset && entry == null)
                continue;

            filteredRows.Add((plugin, entry));
        }

        using var child = ImRaii.Child("##PresetPluginSelectorList"u8, new Vector2(-1, height - (ImGui.GetFrameHeightWithSpacing() * 2.2f)), true);
        if (!child)
            return;

        if (filteredRows.Count == 0)
        {
            ImGuiHelpers.ScaledDummy(16f);
            using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
            {
                ImGuiHelpers.CenteredText("没有符合条件的已安装插件");
            }

            return;
        }

        using var table = ImRaii.Table(
            "##PresetPluginTable"u8,
            4,
            ImGuiTableFlags.RowBg | ImGuiTableFlags.BordersInnerH | ImGuiTableFlags.SizingFixedFit);

        if (!table)
            return;

        ImGui.TableSetupColumn("加入"u8, ImGuiTableColumnFlags.WidthFixed, 44f * scale);
        ImGui.TableSetupColumn("插件"u8, ImGuiTableColumnFlags.WidthStretch);
        ImGui.TableSetupColumn("当前"u8, ImGuiTableColumnFlags.WidthFixed, 64f * scale);
        ImGui.TableSetupColumn("目标状态"u8, ImGuiTableColumnFlags.WidthFixed, 108f * scale);
        ImGui.TableHeadersRow();

        foreach (var (plugin, entry) in filteredRows)
        {
            ImGui.TableNextRow();
            var rowIdKey = plugin.WorkingPluginId != Guid.Empty
                ? plugin.WorkingPluginId.ToString("N")
                : plugin.InternalName;
            using var rowId = ImRaii.PushId(rowIdKey);

            // 加入/移出勾选框
            ImGui.TableNextColumn();
            var inPreset = entry != null;
            if (ImGui.Checkbox("##inPresetCheck"u8, ref inPreset))
            {
                if (inPreset)
                    this.backend.SetProfilePluginState(preset.Guid, plugin.WorkingPluginId, plugin.InternalName, enabled: true, this.showError);
                else
                    this.backend.RemovePluginFromProfile(preset.Guid, plugin.WorkingPluginId, this.showError, plugin.InternalName);

                this.overviewDirty = true;
            }

            // 插件名称
            ImGui.TableNextColumn();
            ImGui.TextUnformatted(plugin.DisplayName);
            if (!string.IsNullOrEmpty(plugin.InternalName) && !string.Equals(plugin.DisplayName, plugin.InternalName, StringComparison.Ordinal))
            {
                ImGui.SameLine(0, 6f * scale);
                ImGui.TextColored(ImGuiColors.DalamudGrey, plugin.InternalName);
            }

            if (plugin.IsDev)
            {
                ImGui.SameLine(0, 6f * scale);
                ImGui.TextColored(ImGuiColors.DalamudYellow, "[本地]");
            }

            // 当前运行状态
            ImGui.TableNextColumn();
            if (plugin.IsLoaded)
                ImGui.TextColored(ImGuiColors.HealerGreen, "已加载");
            else if (plugin.IsWanted)
                ImGui.TextColored(ImGuiColors.DalamudYellow, "待启用");
            else
                ImGui.TextColored(ImGuiColors.DalamudGrey, "已禁用");

            // 合集目标状态
            ImGui.TableNextColumn();
            if (entry != null)
            {
                var currentLabel = entry.TargetEnabled ? "启用" : "禁用";
                ImGui.SetNextItemWidth(-1);
                using var stateCombo = ImRaii.Combo("##targetStateCombo"u8, currentLabel);
                if (stateCombo)
                {
                    if (ImGui.Selectable("启用", entry.TargetEnabled))
                    {
                        this.backend.SetProfilePluginState(preset.Guid, plugin.WorkingPluginId, plugin.InternalName, enabled: true, this.showError);
                        this.overviewDirty = true;
                    }

                    if (ImGui.Selectable("禁用", !entry.TargetEnabled))
                    {
                        this.backend.SetProfilePluginState(preset.Guid, plugin.WorkingPluginId, plugin.InternalName, enabled: false, this.showError);
                        this.overviewDirty = true;
                    }
                }
            }
            else
            {
                ImGui.TextColored(ImGuiColors.DalamudGrey, "—");
            }
        }
    }

    private void DrawMissingPluginsSection(PresetOverviewDto overview, PresetItemDto preset, float height, float scale)
    {
        if (!this.selectedMissingSourcesByPreset.TryGetValue(preset.Guid, out var selectedSources))
        {
            selectedSources = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            this.selectedMissingSourcesByPreset[preset.Guid] = selectedSources;
        }

        // 单来源自动选中；多来源须由用户显式选择
        var confirmedCount = 0;
        foreach (var missing in preset.MissingPlugins)
        {
            if (missing.Candidates.Count == 0)
            {
                selectedSources.Remove(missing.InternalName);
                continue;
            }

            if (missing.Candidates.Count == 1)
            {
                selectedSources[missing.InternalName] = missing.Candidates[0].PluginKey;
                confirmedCount++;
                continue;
            }

            if (selectedSources.TryGetValue(missing.InternalName, out var existingKey) &&
                missing.Candidates.Any(c => string.Equals(c.PluginKey, existingKey, StringComparison.Ordinal)))
            {
                confirmedCount++;
            }
            else
            {
                selectedSources.Remove(missing.InternalName);
            }
        }

        using var bg = ImRaii.PushColor(ImGuiCol.ChildBg, ImGuiColors.WarningBackground with { W = 0.16f });
        using var section = ImRaii.Child("##MissingPluginsSection"u8, new Vector2(-1, height), true);
        if (!section)
            return;

        ImGui.TextColored(ImGuiColors.DalamudOrange, $"缺失插件（{preset.MissingPlugins.Count}）");

        var btnLabel = confirmedCount > 0
            ? $"安装已确认的 {confirmedCount} 个插件"
            : "一键安装缺失插件";
        var btnWidth = ImGuiComponents.GetIconButtonWithTextWidth(FontAwesomeIcon.Download, btnLabel);
        var btnX = ImGui.GetWindowContentRegionMax().X - btnWidth;
        if (btnX > ImGui.GetCursorPosX())
        {
            ImGui.SameLine();
            ImGui.SetCursorPosX(btnX);
        }
        else
        {
            ImGui.SameLine();
        }

        using (ImRaii.Disabled(confirmedCount == 0 || overview.IsBusy))
        {
            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Download, btnLabel))
            {
                this.backend.InstallMissingPluginsForPreset(preset.Guid, selectedSources);
                this.overviewDirty = true;
            }
        }

        ImGui.Separator();

        using var listScroll = ImRaii.Child("##MissingPluginsScroll"u8, ImGui.GetContentRegionAvail(), false);
        if (!listScroll)
            return;

        using var table = ImRaii.Table(
            "##MissingPluginsTable"u8,
            3,
            ImGuiTableFlags.RowBg | ImGuiTableFlags.BordersInnerH | ImGuiTableFlags.SizingFixedFit);

        if (!table)
            return;

        ImGui.TableSetupColumn("插件"u8, ImGuiTableColumnFlags.WidthStretch);
        ImGui.TableSetupColumn("目标状态"u8, ImGuiTableColumnFlags.WidthFixed, 68f * scale);
        ImGui.TableSetupColumn("安装来源"u8, ImGuiTableColumnFlags.WidthFixed, 240f * scale);
        ImGui.TableHeadersRow();

        foreach (var missing in preset.MissingPlugins)
        {
            ImGui.TableNextRow();
            using var rowId = ImRaii.PushId(missing.InternalName);

            ImGui.TableNextColumn();
            ImGui.TextUnformatted(missing.InternalName);

            ImGui.TableNextColumn();
            ImGui.TextColored(
                missing.TargetEnabled ? ImGuiColors.HealerGreen : ImGuiColors.DalamudGrey,
                missing.TargetEnabled ? "启用" : "禁用");

            ImGui.TableNextColumn();
            if (missing.Candidates.Count == 0)
            {
                ImGui.TextColored(ImGuiColors.DalamudGrey, "无可用来源");
            }
            else if (missing.Candidates.Count == 1)
            {
                var c = missing.Candidates[0];
                var label = string.IsNullOrEmpty(c.Version)
                    ? c.RepoDisplayName
                    : $"{c.RepoDisplayName} · v{c.Version}";
                ImGui.TextUnformatted(label);
            }
            else
            {
                selectedSources.TryGetValue(missing.InternalName, out var currentKey);
                var current = !string.IsNullOrEmpty(currentKey)
                    ? missing.Candidates.FirstOrDefault(c => string.Equals(c.PluginKey, currentKey, StringComparison.Ordinal))
                    : null;
                var preview = current == null
                    ? "请选择来源"
                    : string.IsNullOrEmpty(current.Version)
                        ? current.RepoDisplayName
                        : $"{current.RepoDisplayName} · v{current.Version}";

                ImGui.SetNextItemWidth(-1);
                using var combo = ImRaii.Combo("##sourceRepoCombo"u8, preview);
                if (combo)
                {
                    foreach (var candidate in missing.Candidates)
                    {
                        using var candId = ImRaii.PushId(candidate.PluginKey);
                        var itemLabel = string.IsNullOrEmpty(candidate.Version)
                            ? candidate.RepoDisplayName
                            : $"{candidate.RepoDisplayName} · v{candidate.Version}";
                        var isChosen = current != null && string.Equals(candidate.PluginKey, current.PluginKey, StringComparison.Ordinal);
                        if (ImGui.Selectable(itemLabel, isChosen))
                            selectedSources[missing.InternalName] = candidate.PluginKey;
                    }
                }
            }
        }
    }

    private void DrawImportModal()
    {
        if (this.openImportModalNextFrame)
        {
            ImGui.OpenPopup(ImportModalId);
            this.openImportModalNextFrame = false;
        }

        var open = true;
        ImGui.SetNextWindowSize(ImGuiHelpers.ScaledVector2(480f, 260f), ImGuiCond.Appearing);
        using var modal = ImRaii.PopupModal(ImportModalId, ref open, ImGuiWindowFlags.NoResize);
        if (!modal)
            return;

        ImGui.TextUnformatted("合集分享码：");

        if (ImGui.Button("从剪贴板粘贴##PasteShareCode"u8))
        {
            this.importCodeInput = ImGui.GetClipboardText() ?? string.Empty;
            this.importError = string.Empty;
        }

        ImGui.InputTextMultiline(
            "##ImportCodeInput"u8,
            ref this.importCodeInput,
            65535,
            new Vector2(-1, 120f * ImGuiHelpers.GlobalScale));

        if (!string.IsNullOrEmpty(this.importError))
            ImGui.TextColoredWrapped(ImGuiColors.DalamudRed, this.importError);

        ImGuiHelpers.ScaledDummy(4f);

        if (ImGui.Button("导入##ConfirmImportPreset"u8, ImGuiHelpers.ScaledVector2(100f, 0f)))
        {
            if (string.IsNullOrWhiteSpace(this.importCodeInput))
            {
                this.importError = "分享码不能为空";
            }
            else
            {
                string? capturedError = null;
                var imported = this.backend.ImportProfile(this.importCodeInput.Trim(), err => capturedError = err);
                if (imported.HasValue)
                {
                    this.selectedPresetGuid = imported.Value;
                    this.lastSyncedNameGuid = null;
                    this.overviewDirty = true;
                    this.importCodeInput = string.Empty;
                    this.importError = string.Empty;
                    Notify("合集导入成功", "导入分享码", NotificationType.Success);
                    ImGui.CloseCurrentPopup();
                }
                else
                {
                    this.importError = capturedError ?? "导入数据无效或不受支持";
                }
            }
        }

        ImGui.SameLine();

        if (ImGui.Button("取消##CancelImportPreset"u8, ImGuiHelpers.ScaledVector2(100f, 0f)))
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

        var open = true;
        ImGui.SetNextWindowSize(ImGuiHelpers.ScaledVector2(360f, 130f), ImGuiCond.Appearing);
        using var modal = ImRaii.PopupModal(DeleteConfirmModalId, ref open, ImGuiWindowFlags.NoResize);
        if (!modal)
            return;

        ImGui.TextWrapped($"确定要删除合集“{this.pendingDeletePresetName}”吗？此操作无法撤销。");
        ImGuiHelpers.ScaledDummy(8f);

        using (ImRaii.PushColor(ImGuiCol.Button, ImGuiColors.DalamudRed.WithAlpha(0.75f)))
        using (ImRaii.PushColor(ImGuiCol.ButtonHovered, ImGuiColors.DalamudRed.WithAlpha(0.9f)))
        using (ImRaii.PushColor(ImGuiCol.ButtonActive, ImGuiColors.DalamudRed))
        {
            if (ImGui.Button("确认删除##ConfirmDeletePreset"u8, ImGuiHelpers.ScaledVector2(100f, 0f)))
            {
                if (this.pendingDeletePresetGuid is { } guid)
                {
                    this.selectedMissingSourcesByPreset.Remove(guid);
                    this.backend.DeleteProfile(guid, this.showError);
                    if (this.selectedPresetGuid == guid)
                    {
                        this.selectedPresetGuid = null;
                        this.lastSyncedNameGuid = null;
                    }

                    this.overviewDirty = true;
                }

                this.pendingDeletePresetGuid = null;
                this.pendingDeletePresetName = string.Empty;
                ImGui.CloseCurrentPopup();
            }
        }

        ImGui.SameLine();

        if (ImGui.Button("取消##CancelDeletePreset"u8, ImGuiHelpers.ScaledVector2(100f, 0f)))
        {
            this.pendingDeletePresetGuid = null;
            this.pendingDeletePresetName = string.Empty;
            ImGui.CloseCurrentPopup();
        }
    }
}
