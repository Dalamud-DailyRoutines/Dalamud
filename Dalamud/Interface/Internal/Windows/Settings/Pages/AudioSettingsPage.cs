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
///     音频设置页面，管理各插件的音量覆盖与静音状态。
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
    ///     Initializes a new instance of the <see cref="AudioSettingsPage" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="imageCache">插件图标缓存。</param>
    public AudioSettingsPage(DalamudConfiguration configuration, PluginImageCache imageCache)
    {
        this.configuration = configuration;
        this.imageCache    = imageCache;
        searchEntries =
        [
            new SettingsSearchEntry
            (
                SOUND_EFFECTS_TITLE,
                SOUND_EFFECTS_DESC,
                UI_SOUND_SECTION,
                "sound effect sfx 窗口音效",
                this.DrawSoundEffectsRow
            ),
            new SettingsSearchEntry
            (
                PLUGIN_AUDIO_TITLE,
                PLUGIN_AUDIO_DESC,
                PLUGIN_VOLUME_SECTION,
                "audio sound volume mute",
                this.DrawAudioSummaryRow
            )
        ];
    }

    /// <inheritdoc />
    public override SettingsPageKind Kind => SettingsPageKind.Audio;

    /// <inheritdoc />
    public override string Title => "音频";

    /// <inheritdoc />
    public override FontAwesomeIcon Icon => FontAwesomeIcon.VolumeUp;

    /// <inheritdoc />
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => searchEntries;

    /// <inheritdoc />
    public override void OnOpen()
    {
        levels.Clear();
        base.OnOpen();
    }

    /// <inheritdoc />
    public override void Draw()
    {
        UIWidgets.SectionHeader(UI_SOUND_SECTION);
        this.DrawSoundEffectsRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        this.DrawPluginVolumeHeader();
        UIWidgets.Notice
        (
            "##audio_hint",
            NoticeTone.Info,
            "部分插件会通过 Dalamud 播放音频，可在此单独调整各插件的音量或将其静音。"
        );
        ImGuiHelpers.ScaledDummy(8f);

        var rows = GetRows();

        if (rows.Count == 0)
        {
            if (UIWidgets.EmptyState(FontAwesomeIcon.VolumeMute, "暂无插件通过 Dalamud 播放音频", "可以手动添加需要调整音量的插件。", ADD_PLUGIN_LABEL))
                RequestOpenPicker();
            return;
        }

        DrawRows(rows);
    }

    /// <inheritdoc />
    public override void DrawModals()
    {
        if (openPickerPending)
        {
            openPickerPending = false;
            ImGui.OpenPopup(PICKER_POPUP_ID);
        }

        var scale = UITheme.Scale;
        ImGui.SetNextWindowSize(ImGuiHelpers.ScaledVector2(450f, 500f), ImGuiCond.Always);

        using var popupStyle = UIWidgets.PushMenuStyle();
        using var popup      = ImRaii.Popup(PICKER_POPUP_ID);
        if (!popup)
            return;

        var availW = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        UIWidgets.SearchBox("##audio_picker_search", "搜索插件…", ref pickerSearch, availW);
        ImGuiHelpers.ScaledDummy(6f);

        using var list = ImRaii.Child("##audio_picker_list"u8, -Vector2.One, false);
        if (!list)
            return;

        var pm = Service<PluginManager>.GetNullable();
        if (pm == null)
            return;

        var search = pickerSearch.Trim();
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
            var       hasPref  = HasPreference(plugin.EffectiveWorkingPluginId);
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

            DrawPluginIcon(drawList, plugin, new Vector2(rowMin.X + (6f * scale), rowMin.Y + ((rowHeight - iconSize) * 0.5f)), iconSize);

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

            AddOrUpdatePreference(new PluginAudioPreference(plugin.EffectiveWorkingPluginId), true);
            ImGui.CloseCurrentPopup();
            break;
        }
    }

    private static LocalPlugin? FindPlugin(Guid pluginId) =>
        Service<PluginManager>.Get().InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == pluginId);

    private void RequestOpenPicker()
    {
        pickerSearch      = string.Empty;
        openPickerPending = true;
    }

    private void DrawSoundEffectsRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##ui_sfx",
                SOUND_EFFECTS_TITLE,
                SOUND_EFFECTS_DESC,
                this.configuration.EnablePluginUISoundEffects
            ))
            return;

        this.configuration.EnablePluginUISoundEffects = !this.configuration.EnablePluginUISoundEffects;
        this.configuration.QueueSave();
    }

    private void DrawPluginVolumeHeader()
    {
        var start  = ImGui.GetCursorScreenPos();
        var availW = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var btnW   = UIWidgets.GetButtonWidth(ADD_PLUGIN_LABEL, FontAwesomeIcon.Plus);

        ImGui.SetCursorScreenPos
        (
            start with
            {
                Y = start.Y + ((UITheme.ControlHeight - ImGui.GetTextLineHeight()) * 0.5f)
            }
        );
        ImGui.TextColored(UITheme.Text, PLUGIN_VOLUME_SECTION);

        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = start.X + availW - btnW
            }
        );

        if (UIWidgets.Button("##add_audio_section", ADD_PLUGIN_LABEL, ButtonKind.Primary, FontAwesomeIcon.Plus))
            RequestOpenPicker();

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(availW, UITheme.ControlHeight));
        ImGuiHelpers.ScaledDummy(UITheme.ByDensity(6f, 4f));
    }

    private void DrawAudioSummaryRow() =>
        UIWidgets.SettingControlRow
        (
            "##audio_summary",
            PLUGIN_AUDIO_TITLE,
            PLUGIN_AUDIO_DESC,
            UIWidgets.GetButtonWidth(ADD_PLUGIN_LABEL, FontAwesomeIcon.Plus),
            _ =>
            {
                if (UIWidgets.Button("##add_audio_search", ADD_PLUGIN_LABEL, ButtonKind.Primary, FontAwesomeIcon.Plus))
                    RequestOpenPicker();
            }
        );

    private List<Row> GetRows()
    {
        var saved = configuration.PluginAudioPreferences.Select(x => new Row(x, FindPlugin(x.WorkingPluginId)));
        var active = Service<AudioManager>.Get().GetActivePlugins()
                                          .Where(x => !HasPreference(x))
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
            var       hasPref = HasPreference(preference.WorkingPluginId);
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
            DrawPluginIcon(drawList, plugin, iconPos, iconSize);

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
                AddOrUpdatePreference(preference, true);
            }

            ImGui.SetCursorScreenPos(new Vector2(sliderX, ctrlY));

            using (ImRaii.Disabled(preference.IsMuted))
            {
                var percent = preference.Volume * 100f;

                if (UIWidgets.AudioLevelSlider("##volume", ref percent, UpdateLevel(preference.WorkingPluginId), sliderW))
                {
                    preference.Volume = percent / 100f;
                    AddOrUpdatePreference(preference, false);
                }

                if (ImGui.IsItemDeactivatedAfterEdit())
                    configuration.QueueSave();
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

        configuration.PluginAudioPreferences.Remove(removed);
        ApplyAndSave(save: true);
    }

    private void DrawPluginIcon(ImDrawListPtr drawList, LocalPlugin? plugin, Vector2 position, float size)
    {
        var icon = imageCache.DefaultIcon;
        if (plugin != null && imageCache.TryGetIcon(plugin, plugin.Manifest, out var pluginIcon, out _))
            icon = pluginIcon ?? icon;

        var max = position + new Vector2(size);
        drawList.AddImageRounded(icon.Handle, position, max, Vector2.Zero, Vector2.One, uint.MaxValue, MathF.Min(UITheme.Rounding, 6f * UITheme.Scale));
    }

    private float UpdateLevel(Guid pluginId)
    {
        var current = Math.Min(Service<AudioManager>.Get().GetPluginLevel(pluginId), 1f);
        var decayed = Math.Max(levels.GetValueOrDefault(pluginId) - (LEVEL_DECAY_PER_SECOND * ImGui.GetIO().DeltaTime), 0f);
        return levels[pluginId] = MathF.Max(current, decayed);
    }

    private bool HasPreference(Guid pluginId) =>
        configuration.PluginAudioPreferences.Any(x => x.WorkingPluginId == pluginId);

    private void AddOrUpdatePreference(PluginAudioPreference preference, bool save)
    {
        if (!HasPreference(preference.WorkingPluginId))
            configuration.PluginAudioPreferences.Add(preference);

        ApplyAndSave(save);
    }

    private void ApplyAndSave(bool save)
    {
        Service<AudioManager>.Get().ApplyPreferences(configuration.PluginAudioPreferences);
        if (save)
            configuration.QueueSave();
    }

    private readonly record struct Row
    (
        PluginAudioPreference Preference,
        LocalPlugin?          Plugin
    );

    #region 常量

    private const float  LEVEL_DECAY_PER_SECOND = 1.5f;
    private const string PICKER_POPUP_ID        = "##XlAudioPluginPicker";
    private const string UI_SOUND_SECTION       = "界面音效";
    private const string PLUGIN_VOLUME_SECTION  = "插件音量";
    private const string ADD_PLUGIN_LABEL       = "添加插件";
    private const string SOUND_EFFECTS_TITLE    = "窗口音效";
    private const string SOUND_EFFECTS_DESC     = "打开或关闭 Dalamud 界面时将会播放同打开或关闭游戏窗口时一致的系统音效。";
    private const string PLUGIN_AUDIO_TITLE     = "插件音量与静音";
    private const string PLUGIN_AUDIO_DESC      = "手动添加插件并调整其音量覆盖或静音状态。";

    #endregion
}
