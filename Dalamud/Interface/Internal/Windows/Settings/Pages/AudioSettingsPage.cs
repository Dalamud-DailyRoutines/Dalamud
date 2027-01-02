using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Audio.Internal;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 音频设置页面，管理各插件的音量覆盖与静音状态。
/// </summary>
internal sealed class AudioSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration    configuration;
    private readonly PluginImageCache        imageCache;
    private readonly Dictionary<Guid, float> levels = [];
    private readonly SettingsSearchEntry[]   searchEntries;

    private string pickerSearch = string.Empty;
    private bool   openPickerPending;

    /// <summary>
    /// Initializes a new instance of the <see cref="AudioSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="imageCache">插件图标缓存。</param>
    public AudioSettingsPage(DalamudConfiguration configuration, PluginImageCache imageCache)
    {
        this.configuration = configuration;
        this.imageCache    = imageCache;
        this.searchEntries =
        [
            new SettingsSearchEntry("插件音量与静音", "调整各插件的音量或将其静音。", "音频", "audio sound volume mute", this.DrawAudioSummaryRow)
        ];
    }

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.Audio;

    /// <inheritdoc/>
    public override string Title => "音频";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.VolumeUp;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => this.searchEntries;

    /// <inheritdoc/>
    public override void OnOpen()
    {
        this.levels.Clear();
        base.OnOpen();
    }

    /// <inheritdoc/>
    public override float DrawHeaderActions(Vector2 headerStart, float rightX)
    {
        const string ADD_LABEL = "添加插件";
        var          btnWidth  = UIWidgets.GetButtonWidth(ADD_LABEL, FontAwesomeIcon.Plus);
        var          nextRight = rightX - btnWidth;

        ImGui.SetCursorScreenPos
        (
            headerStart with
            {
                X = nextRight
            }
        );

        if (UIWidgets.Button("##add_audio_header", ADD_LABEL, ButtonKind.Primary, FontAwesomeIcon.Plus))
            this.RequestOpenPicker();

        return nextRight - (8f * UITheme.Scale);
    }

    /// <inheritdoc/>
    public override void Draw()
    {
        UIWidgets.Notice
        (
            "##audio_hint",
            NoticeTone.Info,
            "可在此调整各插件的音量或静音，效果与游戏系统音量叠加生效；插件播放音频后会自动出现，也可手动添加。部分插件可能使用其他方式播放音频。"
        );
        ImGuiHelpers.ScaledDummy(8f);

        var rows = this.GetRows();

        if (rows.Count == 0)
        {
            if (UIWidgets.EmptyState(FontAwesomeIcon.VolumeMute, "暂无插件通过 Dalamud 播放音频", "可手动添加需要调整音量的插件。", "添加插件"))
                this.RequestOpenPicker();
            return;
        }

        this.DrawRows(rows);
    }

    /// <inheritdoc/>
    public override void DrawModals()
    {
        if (this.openPickerPending)
        {
            this.openPickerPending = false;
            ImGui.OpenPopup(PICKER_POPUP_ID);
        }

        var scale = UITheme.Scale;
        ImGui.SetNextWindowSize(new Vector2(400f * scale, 420f * scale), ImGuiCond.Appearing);

        using var popupStyle = UIWidgets.PushMenuStyle();
        using var popup      = ImRaii.Popup(PICKER_POPUP_ID);
        if (!popup)
            return;

        var availW = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        UIWidgets.SearchBox("##audio_picker_search", "搜索插件…", ref this.pickerSearch, availW);
        ImGuiHelpers.ScaledDummy(6f);

        using var list = ImRaii.Child("##audio_picker_list"u8, new Vector2(-1f, -1f), false);
        if (!list)
            return;

        var pm = Service<PluginManager>.GetNullable();
        if (pm == null)
            return;

        var search = this.pickerSearch.Trim();
        var plugins = pm.InstalledPlugins
                        .Where
                        (p => string.IsNullOrEmpty(search)                                ||
                              p.Name.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                              p.Manifest.InternalName.Contains(search, StringComparison.OrdinalIgnoreCase)
                        )
                        .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                        .ToList();

        if (plugins.Count == 0)
        {
            UIWidgets.EmptyState(FontAwesomeIcon.Search, "未找到匹配的插件", "请尝试更换关键词。");
            return;
        }

        var rowHeight = UITheme.ByDensity(42f, 34f) * scale;
        var iconSize  = UITheme.ByDensity(24f, 20f) * scale;
        var drawList  = ImGui.GetWindowDrawList();

        foreach (var plugin in plugins)
        {
            var       hasPref  = this.HasPreference(plugin.EffectiveWorkingPluginId);
            using var id       = ImRaii.PushId(plugin.Manifest.InternalName);
            using var disabled = ImRaii.Disabled(hasPref);

            var rowMin = ImGui.GetCursorScreenPos();
            var rowW   = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
            var rowMax = new Vector2(rowMin.X + rowW, rowMin.Y + rowHeight);

            var clicked = ImGui.InvisibleButton("##pick", new Vector2(rowW, rowHeight));
            var hovered = !hasPref && ImGui.IsItemHovered();

            if (hovered)
            {
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                drawList.AddRectFilled(rowMin, rowMax, UITheme.U32(UITheme.RowHover), UITheme.Rounding);
            }

            this.DrawPluginIcon(drawList, plugin, new Vector2(rowMin.X + (6f * scale), rowMin.Y + ((rowHeight - iconSize) * 0.5f)), iconSize);

            var textLeft = rowMin.X + iconSize + (14f * scale);
            var textMaxW = MathF.Max(1f, rowMax.X - textLeft - (8f * scale));
            var tag = hasPref ?
                          "已添加" :
                          null;
            if (tag == null && plugin.IsDev)
                tag = "开发版";
            var tagW = tag != null ?
                           UIWidgets.GetBadgeWidth(tag) + (6f * scale) :
                           0f;
            var fitted = UIText.Fit(plugin.Name, MathF.Max(1f, textMaxW - tagW));
            var textY  = rowMin.Y + ((rowHeight - ImGui.GetTextLineHeight()) * 0.5f);

            drawList.AddText
            (
                new Vector2(textLeft, textY),
                UITheme.U32
                (
                    hasPref ?
                        UITheme.TextMuted :
                        UITheme.Text
                ),
                fitted.Text ?? string.Empty
            );

            if (tag != null)
            {
                var tagColor = hasPref ?
                                   UITheme.TextMuted :
                                   UITheme.Warning;
                UIWidgets.DrawBadge(drawList, tag, tagColor, new Vector2(textLeft + fitted.Width + (6f * scale), textY));
            }

            if (!clicked || plugin.EffectiveWorkingPluginId == Guid.Empty)
                continue;

            this.AddOrUpdatePreference(new PluginAudioPreference(plugin.EffectiveWorkingPluginId), save: true);
            ImGui.CloseCurrentPopup();
            break;
        }
    }

    private static LocalPlugin? FindPlugin(Guid pluginId) =>
        Service<PluginManager>.Get().InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == pluginId);

    private void RequestOpenPicker()
    {
        this.pickerSearch      = string.Empty;
        this.openPickerPending = true;
    }

    private void DrawAudioSummaryRow()
    {
        const string LABEL = "添加插件";

        UIWidgets.SettingControlRow
        (
            "##audio_summary",
            "插件音量与静音",
            "手动添加插件并调整其音量覆盖或静音状态。",
            UIWidgets.GetButtonWidth(LABEL, FontAwesomeIcon.Plus),
            _ =>
            {
                if (UIWidgets.Button("##add_audio_search", LABEL, ButtonKind.Primary, FontAwesomeIcon.Plus))
                    this.RequestOpenPicker();
            }
        );
    }

    private List<Row> GetRows()
    {
        var saved = this.configuration.PluginAudioPreferences.Select(x => new Row(x, FindPlugin(x.WorkingPluginId)));
        var active = Service<AudioManager>.Get().GetActivePlugins()
                                          .Where(x => !this.HasPreference(x))
                                          .Select(x => new Row(new PluginAudioPreference(x), FindPlugin(x)))
                                          .Where(x => x.Plugin != null);

        return
        [
            .. saved.Concat(active)
                    .OrderBy(x => x.Plugin?.Name ?? "未知插件", StringComparer.OrdinalIgnoreCase)
                    .ThenBy(x => x.Preference.WorkingPluginId)
        ];
    }

    private void DrawRows(List<Row> rows)
    {
        var                    scale     = UITheme.Scale;
        var                    rowHeight = UITheme.ByDensity(50f, 40f) * scale;
        var                    iconSize  = UITheme.ByDensity(28f, 22f) * scale;
        var                    btnSize   = UIWidgets.IconButtonSize;
        var                    gap       = 6f * scale;
        var                    drawList  = ImGui.GetWindowDrawList();
        PluginAudioPreference? removed   = null;

        for (var i = 0; i < rows.Count; i++)
        {
            var (preference, plugin) = rows[i];
            var       hasPref = this.HasPreference(preference.WorkingPluginId);
            using var id      = ImRaii.PushId(preference.WorkingPluginId.ToString());

            var rowMin = ImGui.GetCursorScreenPos();
            var rowW   = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
            var rowMax = new Vector2(rowMin.X + rowW, rowMin.Y + rowHeight);

            if (i > 0)
            {
                drawList.AddLine
                (
                    rowMin,
                    new Vector2(rowMax.X, rowMin.Y),
                    UITheme.U32(UITheme.Divider),
                    1f
                );
            }

            if (ImGui.IsWindowHovered() && ImGui.IsMouseHoveringRect(rowMin, rowMax))
                drawList.AddRectFilled(rowMin, rowMax, UITheme.U32(UITheme.RowHover), UITheme.Rounding);

            var sliderW = Math.Clamp(rowW * 0.36f, 100f * scale, 190f * scale);
            var ctrlY   = rowMin.Y + ((rowHeight - UITheme.ControlHeight) * 0.5f);
            var delX    = rowMax.X - btnSize - (4f                        * scale);
            var sliderX = delX     - gap     - sliderW;
            var muteX   = sliderX  - gap     - btnSize;

            var iconPos = new Vector2(rowMin.X + (4f * scale), rowMin.Y + ((rowHeight - iconSize) * 0.5f));
            this.DrawPluginIcon(drawList, plugin, iconPos, iconSize);

            var textLeft = iconPos.X + iconSize + (10f * scale);
            var textMaxW = MathF.Max(1f, muteX - textLeft - (10f * scale));
            var name     = plugin?.Name ?? "未知插件";
            var isDev    = plugin is { IsDev: true };
            var tagW = isDev ?
                           UIWidgets.GetBadgeWidth("开发版") + (6f * scale) :
                           0f;
            var fitted = UIText.Fit(name, MathF.Max(1f, textMaxW - tagW));
            var textY  = rowMin.Y + ((rowHeight - ImGui.GetTextLineHeight()) * 0.5f);

            drawList.AddText(new Vector2(textLeft, textY), UITheme.U32(UITheme.Text), fitted.Text ?? string.Empty);

            if (isDev)
                UIWidgets.DrawBadge(drawList, "开发版", UITheme.Warning, new Vector2(textLeft + fitted.Width + (6f * scale), textY));

            if (fitted.IsTruncated      &&
                ImGui.IsWindowHovered() &&
                ImGui.IsMouseHoveringRect
                (
                    rowMin with
                    {
                        X = textLeft
                    },
                    rowMax with
                    {
                        X = textLeft + fitted.Width
                    }
                ))
                ImGui.SetTooltip(name);

            ImGui.SetCursorScreenPos(new Vector2(muteX, ctrlY));
            var muteIcon = preference.IsMuted ?
                               FontAwesomeIcon.VolumeMute :
                               FontAwesomeIcon.VolumeUp;
            var muteTip = preference.IsMuted ?
                              "取消静音此插件" :
                              "静音此插件";

            if (UIWidgets.IconButton
                (
                    "##mute",
                    muteIcon,
                    muteTip,
                    preference.IsMuted ?
                        UITheme.Error :
                        null,
                    selected: preference.IsMuted
                ))
            {
                preference.IsMuted = !preference.IsMuted;
                this.AddOrUpdatePreference(preference, save: true);
            }

            ImGui.SetCursorScreenPos(new Vector2(sliderX, ctrlY));

            using (ImRaii.Disabled(preference.IsMuted))
            {
                var percent = preference.Volume * 100f;

                if (UIWidgets.AudioLevelSlider("##volume", ref percent, this.UpdateLevel(preference.WorkingPluginId), sliderW))
                {
                    preference.Volume = percent / 100f;
                    this.AddOrUpdatePreference(preference, save: false);
                }

                if (ImGui.IsItemDeactivatedAfterEdit())
                    this.configuration.QueueSave();
            }

            if (hasPref)
            {
                ImGui.SetCursorScreenPos(new Vector2(delX, ctrlY));
                if (UIWidgets.IconButton("##remove", FontAwesomeIcon.Trash, "移除此项覆盖设置", UITheme.Error))
                    removed = preference;
            }

            ImGui.SetCursorScreenPos(rowMin);
            ImGui.Dummy(new Vector2(rowW, rowHeight));
        }

        if (removed == null)
            return;

        this.configuration.PluginAudioPreferences.Remove(removed);
        this.ApplyAndSave(save: true);
    }

    private void DrawPluginIcon(ImDrawListPtr drawList, LocalPlugin? plugin, Vector2 position, float size)
    {
        var icon = this.imageCache.DefaultIcon;
        if (plugin != null && this.imageCache.TryGetIcon(plugin, plugin.Manifest, out var pluginIcon, out _))
            icon = pluginIcon ?? icon;

        var max = position + new Vector2(size);
        drawList.AddImageRounded(icon.Handle, position, max, Vector2.Zero, Vector2.One, uint.MaxValue, MathF.Min(UITheme.Rounding, 6f * UITheme.Scale));

        if (plugin is { IsDev: true })
            drawList.AddImage(this.imageCache.DevPluginIcon.Handle, position, max, Vector2.Zero, Vector2.One, ImGui.GetColorU32(new Vector4(1f, 1f, 1f, 0.7f)));
    }

    private float UpdateLevel(Guid pluginId)
    {
        var current = Math.Min(Service<AudioManager>.Get().GetPluginLevel(pluginId), 1f);
        var decayed = Math.Max(this.levels.GetValueOrDefault(pluginId) - (LEVEL_DECAY_PER_SECOND * ImGui.GetIO().DeltaTime), 0f);
        return this.levels[pluginId] = MathF.Max(current, decayed);
    }

    private bool HasPreference(Guid pluginId) =>
        this.configuration.PluginAudioPreferences.Any(x => x.WorkingPluginId == pluginId);

    private void AddOrUpdatePreference(PluginAudioPreference preference, bool save)
    {
        if (!this.HasPreference(preference.WorkingPluginId))
            this.configuration.PluginAudioPreferences.Add(preference);

        this.ApplyAndSave(save);
    }

    private void ApplyAndSave(bool save)
    {
        Service<AudioManager>.Get().ApplyPreferences(this.configuration.PluginAudioPreferences);
        if (save)
            this.configuration.QueueSave();
    }

    private readonly record struct Row
    (
        PluginAudioPreference Preference,
        LocalPlugin?          Plugin
    );

    #region 常量

    private const float  LEVEL_DECAY_PER_SECOND = 1.5f;
    private const string PICKER_POPUP_ID        = "##XlAudioPluginPicker";

    #endregion
}
