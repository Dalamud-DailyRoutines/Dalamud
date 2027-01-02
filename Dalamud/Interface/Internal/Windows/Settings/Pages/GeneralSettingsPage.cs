using System.Collections.Generic;
using System.Linq;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Text;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
///     常规设置页面。
/// </summary>
internal sealed class GeneralSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration  configuration;
    private readonly XivChatType[]         chatTypes;
    private readonly string[]              chatTypeLabels;
    private readonly SettingsSearchEntry[] searchEntries;

    /// <summary>
    ///     Initializes a new instance of the <see cref="GeneralSettingsPage" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public GeneralSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration = configuration;
        chatTypes          = Enum.GetValues<XivChatType>();
        chatTypeLabels     = [.. chatTypes.Select(x => x.ToString())];

        searchEntries =
        [
            new SettingsSearchEntry
            (
                "Dalamud 聊天频道",
                "Dalamud 及插件输出的常规消息会发送到的聊天频道。",
                "消息与通知",
                "chat channel xivchattype",
                DrawChatTypeRow
            ),
            new SettingsSearchEntry
            (
                "进入副本时发送聊天栏消息",
                "进入副本时，发送一条聊天消息说明当前进入的副本。",
                "消息与通知",
                "duty finder chat message",
                DrawDutyChatRow
            ),
            new SettingsSearchEntry
            (
                "发送登录欢迎消息",
                "登录时，发送 Dalamud 登录欢迎消息。",
                "消息与通知",
                "welcome login",
                DrawWelcomeRow
            ),
            new SettingsSearchEntry
            (
                "欢迎消息包含已加载插件",
                "登录时发送的 Dalamud 登录欢迎消息中将会同时输出所有已加载插件的名称。",
                "消息与通知",
                "welcome plugins loaded",
                DrawWelcomePluginsRow
            ),
            new SettingsSearchEntry
            (
                "游戏加载前等待插件",
                "首次加载全部插件完成前，暂时阻止游戏继续加载。",
                "系统集成与数据",
                "startup resume load",
                DrawResumeGameRow
            ),
            new SettingsSearchEntry
            (
                "任务准备出发时闪烁游戏任务栏图标",
                "副本任务准备出发时，高亮闪烁游戏在任务栏的图标以提醒。",
                "系统集成与数据",
                "duty finder taskbar flash",
                DrawDutyFlashRow
            ),
            new SettingsSearchEntry
            (
                "在“系统”菜单中添加 Dalamud 相关条目",
                "在“系统”菜单中添加“Dalamud 插件”与“Dalamud 设置”条目，以快捷打开“插件安装器”与“Dalamud 设置”界面。",
                "系统集成与数据",
                "system menu button",
                DrawSystemMenuRow
            ),
            new SettingsSearchEntry
            (
                "匿名上传市场数据",
                "浏览“市场布告板”时匿名上传市场数据至“Universalis”网站。\n※这些数据无法关联到上传者。",
                "系统集成与数据",
                "universalis market board",
                DrawMarketBoardRow
            )
        ];
    }

    /// <inheritdoc />
    public override SettingsPageKind Kind => SettingsPageKind.General;

    /// <inheritdoc />
    public override string Title => "常规";

    /// <inheritdoc />
    public override FontAwesomeIcon Icon => FontAwesomeIcon.SlidersH;

    /// <inheritdoc />
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => searchEntries;

    /// <inheritdoc />
    public override void Draw()
    {
        UIWidgets.SectionHeader("消息与通知");
        DrawChatTypeRow();
        DrawDutyChatRow();
        DrawWelcomeRow();
        DrawWelcomePluginsRow();
        

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("系统集成与数据");
        DrawResumeGameRow();
        DrawSystemMenuRow();
        DrawDutyFlashRow();
        DrawMarketBoardRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(8f);

        ImGui.TextColored(UITheme.TextMuted, $"Dalamud 与插件总内存占用：{Util.FormatBytes(GC.GetTotalMemory(false))}");
        ImGuiHelpers.ScaledDummy(6f);
    }

    private void DrawChatTypeRow()
    {
        var currentValue = configuration.GeneralChatType;
        var currentIndex = Array.IndexOf(chatTypes, currentValue);

        if (currentIndex < 0)
        {
            currentValue = XivChatType.Debug;
            currentIndex = Array.IndexOf(chatTypes, currentValue);
        }

        UIWidgets.SettingControlRow
        (
            "##chat_type",
            "Dalamud 聊天频道",
            "Dalamud 及插件输出的常规消息会发送到的聊天频道。",
            200f * UITheme.Scale,
            width =>
            {
                var nextIndex = currentIndex;
                if (!UIWidgets.Combo("##chat_type_combo", ref nextIndex, chatTypeLabels, width))
                    return;

                configuration.GeneralChatType = chatTypes[nextIndex];
                configuration.QueueSave();
            }
        );

        if (configuration.GeneralChatType != XivChatType.None)
            return;

        ImGuiHelpers.ScaledDummy(2f);
        UIWidgets.Notice("##chat_type_warn", NoticeTone.Warning, "请勿选择“None”，否则无法接收 Dalamud 常规消息。");
    }

    private void DrawResumeGameRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##resume_after_load",
                "等待插件加载",
                "首次加载全部插件完成前，暂时阻止游戏继续加载。",
                configuration.IsResumeGameAfterPluginLoad
            ))
            return;

        configuration.IsResumeGameAfterPluginLoad = !configuration.IsResumeGameAfterPluginLoad;
        configuration.QueueSave();
    }

    private void DrawDutyFlashRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##duty_flash",
                "任务准备出发时闪烁游戏任务栏图标",
                "副本任务准备出发时，高亮闪烁游戏在任务栏的图标以提醒。",
                configuration.DutyFinderTaskbarFlash
            ))
            return;

        configuration.DutyFinderTaskbarFlash = !configuration.DutyFinderTaskbarFlash;
        configuration.QueueSave();
    }

    private void DrawDutyChatRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##duty_chat",
                "进入副本时发送聊天栏消息",
                "进入副本时，发送一条聊天消息说明当前进入的副本。",
                configuration.DutyFinderChatMessage
            ))
            return;

        configuration.DutyFinderChatMessage = !configuration.DutyFinderChatMessage;
        configuration.QueueSave();
    }

    private void DrawWelcomeRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##welcome_msg",
                "发送登录欢迎消息",
                "登录时，发送 Dalamud 登录欢迎消息。",
                configuration.PrintDalamudWelcomeMsg
            ))
            return;

        configuration.PrintDalamudWelcomeMsg = !configuration.PrintDalamudWelcomeMsg;
        configuration.QueueSave();
    }

    private void DrawWelcomePluginsRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##welcome_plugins",
                "欢迎消息包含已加载插件",
                "登录时发送的 Dalamud 登录欢迎消息中将会同时输出所有已加载插件的名称。",
                configuration.PrintPluginsWelcomeMsg
            ))
            return;

        configuration.PrintPluginsWelcomeMsg = !configuration.PrintPluginsWelcomeMsg;
        configuration.QueueSave();
    }

    private void DrawSystemMenuRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##system_menu",
                "在“系统”菜单中添加 Dalamud 相关条目",
                "在“系统”菜单中添加“Dalamud 插件”与“Dalamud 设置”条目，以快捷打开“插件安装器”与“Dalamud 设置”界面。",
                configuration.DoButtonsSystemMenu
            ))
            return;

        configuration.DoButtonsSystemMenu = !configuration.DoButtonsSystemMenu;
        configuration.QueueSave();
    }

    private void DrawMarketBoardRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##mb_collect",
                "匿名上传市场数据",
                "浏览“市场布告板”时匿名上传市场数据至“Universalis”网站。\n※这些数据无法关联到上传者。",
                configuration.IsMbCollect
            ))
            return;

        configuration.IsMbCollect = !configuration.IsMbCollect;
        configuration.QueueSave();
    }
}
