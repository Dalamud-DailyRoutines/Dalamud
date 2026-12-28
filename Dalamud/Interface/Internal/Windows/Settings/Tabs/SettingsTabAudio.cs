using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Numerics;
using Dalamud.Audio.Internal;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Components;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.Settings.Tabs;

[SuppressMessage("StyleCop.CSharp.DocumentationRules", "SA1600:Elements should be documented", Justification = "Internals")]
internal sealed class SettingsTabAudio : SettingsTab
{
    private readonly Dictionary<Guid, float> levels = [];

    private string                      pickerSearch = string.Empty;
    private List<PluginAudioPreference> preferences  = [];

    public override SettingsEntry[] Entries { get; } = [];

    public override string Title => "音频";

    public override SettingsOpenKind Kind => SettingsOpenKind.Audio;

    public override void OnOpen()
    {
        this.levels.Clear();
        this.Preview();

        base.OnOpen();
    }

    public override void OnClose()
    {
        Service<AudioManager>.Get().LoadPreferences();

        base.OnClose();
    }

    public override void Draw()
    {
        ImGui.TextColoredWrapped(ImGuiColors.DalamudWhite, "可在此调整各插件的音量或将其静音。此设置将在游戏系统设置中的声音设置基础上叠加生效。");
        ImGui.TextColoredWrapped(ImGuiColors.DalamudGrey,  "当插件通过 Dalamud 播放音频后会自动出现在此处，也可以手动添加。");
        ImGui.TextColoredWrapped(ImGuiColors.DalamudGrey,  "部分插件可能通过其他方式播放音频，不会在此处生效。");

        ImGuiHelpers.ScaledDummy(5);

        var rows = this.GetRows();
        if (rows.Count == 0)
            DrawEmptyHint();
        else
            this.DrawRows(rows);

        this.DrawAddButton();

        base.Draw();
    }

    public override void Load()
    {
        this.preferences = Copy(Service<DalamudConfiguration>.Get().PluginAudioPreferences);

        base.Load();
    }

    public override void Save()
    {
        Service<DalamudConfiguration>.Get().PluginAudioPreferences = Copy(this.preferences);
        Service<AudioManager>.Get().LoadPreferences();

        base.Save();
    }

    private static List<PluginAudioPreference> Copy(List<PluginAudioPreference> source) =>
    [
        .. source.Select
        (x => new PluginAudioPreference(x.WorkingPluginId)
            {
                Volume  = x.Volume,
                IsMuted = x.IsMuted
            }
        )
    ];

    private static void DrawEmptyHint()
    {
        ImGuiHelpers.ScaledDummy(20);

        using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
            ImGuiHelpers.CenteredText("暂无插件通过 Dalamud 播放过音频。");

        ImGuiHelpers.ScaledDummy(2);
    }

    private static LocalPlugin? FindPlugin(Guid pluginId) =>
        Service<PluginManager>.Get().InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == pluginId);

    private static void DrawPlugin(LocalPlugin? plugin, float height)
    {
        var imageCache = Service<PluginImageCache>.Get();

        var icon = imageCache.DefaultIcon;
        if (plugin != null && imageCache.TryGetIcon(plugin, plugin.Manifest, out var pluginIcon, out _))
            icon = pluginIcon ?? icon;

        var iconPosition = ImGui.GetCursorPos();
        ImGui.Image(icon.Handle, new Vector2(height));

        if (plugin is { IsDev: true })
        {
            ImGui.SetCursorPos(iconPosition);
            using (ImRaii.PushStyle(ImGuiStyleVar.Alpha, 0.7f))
                ImGui.Image(imageCache.DevPluginIcon.Handle, new Vector2(height));
        }

        ImGui.SameLine();
        ImGui.SetCursorPosY(iconPosition.Y + ((height - ImGui.GetTextLineHeight()) / 2));
        ImGui.Text(GetPluginName(plugin));
    }

    private static string GetPluginName(LocalPlugin? plugin)
    {
        if (plugin == null)
            return "未知插件";

        return plugin.IsDev ?
                   $"{plugin.Name} [开发版]" :
                   plugin.Name;
    }

    private static bool DrawSlider(ref float percent, float level)
    {
        var drawList = ImGui.GetWindowDrawList();
        drawList.ChannelsSplit(CHANNEL_COUNT);
        drawList.ChannelsSetCurrent(SLIDER_CHANNEL);

        ImGui.SetNextItemWidth(200 * ImGuiHelpers.GlobalScale);

        bool isChanged;
        using (ImRaii.PushColor(ImGuiCol.FrameBg, Vector4.Zero)
                     .Push(ImGuiCol.FrameBgHovered, Vector4.Zero)
                     .Push(ImGuiCol.FrameBgActive,  Vector4.Zero))
            isChanged = ImGui.SliderFloat("###volume", ref percent, 0, 100, "%.0f%%", ImGuiSliderFlags.AlwaysClamp);

        drawList.ChannelsSetCurrent(LEVEL_CHANNEL);
        DrawLevel(drawList, level);
        drawList.ChannelsMerge();

        return isChanged;
    }

    private static ImGuiCol GetFrameColor()
    {
        if (ImGui.IsItemActive())
            return ImGuiCol.FrameBgActive;

        return ImGui.IsItemHovered() ?
                   ImGuiCol.FrameBgHovered :
                   ImGuiCol.FrameBg;
    }

    private static void DrawLevel(ImDrawListPtr drawList, float level)
    {
        var rounding = ImGui.GetStyle().FrameRounding;
        var start    = ImGui.GetItemRectMin();
        var end      = ImGui.GetItemRectMax();

        drawList.AddRectFilled(start, end, ImGui.GetColorU32(GetFrameColor()), rounding);

        if (level <= 0)
            return;

        var levelColor = ImGuiColors.HealerGreen with
        {
            W = LEVEL_OPACITY
        };
        end.X = start.X + ((end.X - start.X) * level);
        drawList.AddRectFilled(start, end, ImGui.GetColorU32(levelColor), rounding);
    }

    private List<Row> GetRows()
    {
        var saved = this.preferences.Select(x => new Row(x, FindPlugin(x.WorkingPluginId)));
        var active = Service<AudioManager>.Get().GetActivePlugins()
                                          .Where(x => !this.HasPreference(x))
                                          .Select(x => new Row(new(x), FindPlugin(x)))
                                          .Where(x => x.Plugin != null);

        return [.. saved.Concat(active).OrderBy(x => GetPluginName(x.Plugin), StringComparer.Ordinal).ThenBy(x => x.Preference.WorkingPluginId)];
    }

    private void DrawRows(List<Row> rows)
    {
        PluginAudioPreference? removed = null;

        foreach (var (preference, plugin) in rows)
        {
            using var id = ImRaii.PushId(preference.WorkingPluginId.ToString());

            var height = 32 * ImGuiHelpers.GlobalScale;
            var rowY   = ImGui.GetCursorPosY();
            DrawPlugin(plugin, height);

            ImGui.SameLine();
            ImGui.SetCursorPos
            (
                new Vector2
                (
                    ImGui.GetWindowWidth() - (320                               * ImGuiHelpers.GlobalScale),
                    rowY                   + ((height - ImGui.GetFrameHeight()) / 2)
                )
            );

            this.DrawMute(preference);
            ImGui.SameLine();
            this.DrawVolume(preference);

            if (this.HasPreference(preference.WorkingPluginId))
            {
                ImGui.SameLine();
                if (ImGuiComponents.IconButton("###remove", FontAwesomeIcon.Trash))
                    removed = preference;

                if (ImGui.IsItemHovered())
                    ImGui.SetTooltip("移除此项覆盖设置");
            }

            ImGui.SetCursorPosY(rowY + height + ImGui.GetStyle().ItemSpacing.Y);
        }

        if (removed == null)
            return;

        this.preferences.Remove(removed);
        this.Preview();
    }

    private void DrawMute(PluginAudioPreference preference)
    {
        var icon = preference.IsMuted ?
                       FontAwesomeIcon.VolumeMute :
                       FontAwesomeIcon.VolumeUp;

        if (ImGuiComponents.IconButton("###mute", icon))
        {
            preference.IsMuted = !preference.IsMuted;
            this.Apply(preference);
        }

        if (!ImGui.IsItemHovered())
            return;

        ImGui.SetTooltip
        (
            preference.IsMuted ?
                "取消静音此插件" :
                "静音此插件"
        );
    }

    private void DrawVolume(PluginAudioPreference preference)
    {
        using var disabled = ImRaii.Disabled(preference.IsMuted);

        var percent = preference.Volume * 100;
        if (!DrawSlider(ref percent, this.UpdateLevel(preference.WorkingPluginId)))
            return;

        preference.Volume = percent / 100;
        this.Apply(preference);
    }

    private float UpdateLevel(Guid pluginId)
    {
        var current = Math.Min(Service<AudioManager>.Get().GetPluginLevel(pluginId), 1);
        var decayed = Math.Max(this.levels.GetValueOrDefault(pluginId) - (LEVEL_DECAY_PER_SECOND * ImGui.GetIO().DeltaTime), 0);

        return this.levels[pluginId] = current > decayed ?
                                           current :
                                           decayed;
    }

    private void DrawAddButton()
    {
        var pickerId = DalamudComponents.DrawPluginPicker
        (
            "###audioPicker",
            ref this.pickerSearch,
            this.OnPluginPicked,
            x => this.HasPreference(x.EffectiveWorkingPluginId)
        );

        const FontAwesomeIcon ADD_BUTTON_ICON = FontAwesomeIcon.Plus;
        const string          ADD_BUTTON_TEXT = "添加新的覆盖设置";

        ImGuiHelpers.CenterCursorFor(ImGuiComponents.GetIconButtonWithTextWidth(ADD_BUTTON_ICON, ADD_BUTTON_TEXT));
        if (!ImGuiComponents.IconButtonWithText(ADD_BUTTON_ICON, ADD_BUTTON_TEXT))
            return;

        this.pickerSearch = string.Empty;
        ImGui.OpenPopup(pickerId);
    }

    private void OnPluginPicked(LocalPlugin plugin)
    {
        var id = plugin.EffectiveWorkingPluginId;
        if (id == Guid.Empty)
            throw new InvalidOperationException("Plugin ID is empty.");

        this.Apply(new(id));
    }

    private bool HasPreference(Guid pluginId) => this.preferences.Any(x => x.WorkingPluginId == pluginId);

    private void Apply(PluginAudioPreference preference)
    {
        if (!this.HasPreference(preference.WorkingPluginId))
            this.preferences.Add(preference);

        this.Preview();
    }

    private void Preview() => Service<AudioManager>.Get().ApplyPreferences(this.preferences);

    private readonly record struct Row
    (
        PluginAudioPreference Preference,
        LocalPlugin?          Plugin
    );

    #region 常量

    private const float LEVEL_DECAY_PER_SECOND = 1.5f;
    private const float LEVEL_OPACITY          = 0.5f;

    private const int LEVEL_CHANNEL  = 0;
    private const int SLIDER_CHANNEL = 1;
    private const int CHANNEL_COUNT  = 2;

    #endregion
}
