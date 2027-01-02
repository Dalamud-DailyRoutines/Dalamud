using System.Collections.Generic;
using System.Linq;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Text;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 常规设置页面，包含消息与通知、副本提醒与启动集成配置。
/// </summary>
internal sealed class GeneralSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration  configuration;
    private readonly XivChatType[]         chatTypes;
    private readonly string[]              chatTypeLabels;
    private readonly SettingsSearchEntry[] searchEntries;

    /// <summary>
    /// Initializes a new instance of the <see cref="GeneralSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public GeneralSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration  = configuration;
        this.chatTypes      = Enum.GetValues<XivChatType>();
        this.chatTypeLabels = [.. this.chatTypes.Select(x => x.ToString())];

        this.searchEntries =
        [
            new SettingsSearchEntry
            (
                CHAT_TYPE_TITLE,
                CHAT_TYPE_DESC,
                MESSAGES_SECTION,
                "chat channel xivchattype",
                this.DrawChatTypeRow
            ),
            new SettingsSearchEntry
            (
                NOTIFICATION_POS_TITLE,
                NOTIFICATION_POS_DESC,
                MESSAGES_SECTION,
                "notification toast position 通知位置",
                DrawNotificationPositionRow
            ),
            new SettingsSearchEntry
            (
                WELCOME_MSG_TITLE,
                WELCOME_MSG_DESC,
                MESSAGES_SECTION,
                "welcome login",
                this.DrawWelcomeRow
            ),
            new SettingsSearchEntry
            (
                WELCOME_PLUGINS_TITLE,
                WELCOME_PLUGINS_DESC,
                MESSAGES_SECTION,
                "welcome plugins loaded",
                this.DrawWelcomePluginsRow
            ),
            new SettingsSearchEntry
            (
                DUTY_CHAT_TITLE,
                DUTY_CHAT_DESC,
                DUTY_REMINDER_SECTION,
                "duty finder chat message",
                this.DrawDutyChatRow
            ),
            new SettingsSearchEntry
            (
                DUTY_FLASH_TITLE,
                DUTY_FLASH_DESC,
                DUTY_REMINDER_SECTION,
                "duty finder taskbar flash",
                this.DrawDutyFlashRow
            ),
            new SettingsSearchEntry
            (
                RESUME_GAME_TITLE,
                RESUME_GAME_DESC,
                STARTUP_INTEGRATION_SECTION,
                "startup resume load 游戏加载前",
                this.DrawResumeGameRow
            ),
            new SettingsSearchEntry
            (
                SYSTEM_MENU_TITLE,
                SYSTEM_MENU_DESC,
                STARTUP_INTEGRATION_SECTION,
                "system menu button",
                this.DrawSystemMenuRow
            ),
            new SettingsSearchEntry
            (
                TITLE_MENU_TITLE,
                TITLE_MENU_DESC,
                STARTUP_INTEGRATION_SECTION,
                "title screen menu tsm 标题界面",
                this.DrawTitleScreenMenuRow
            ),
            new SettingsSearchEntry
            (
                SEASONAL_EVENTS_TITLE,
                SEASONAL_EVENTS_DESC,
                STARTUP_INTEGRATION_SECTION,
                "seasonal event april 季节活动",
                this.DrawSeasonalEventsRow
            ),
            new SettingsSearchEntry
            (
                MARKET_BOARD_TITLE,
                MARKET_BOARD_DESC,
                STARTUP_INTEGRATION_SECTION,
                "universalis market board",
                this.DrawMarketBoardRow
            )
        ];
    }

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.General;

    /// <inheritdoc/>
    public override string Title => "常规";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.SlidersH;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => this.searchEntries;

    /// <inheritdoc/>
    public override void Draw()
    {
        UIWidgets.SectionHeader(MESSAGES_SECTION);
        this.DrawChatTypeRow();
        DrawNotificationPositionRow();
        this.DrawWelcomeRow();
        this.DrawWelcomePluginsRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader(DUTY_REMINDER_SECTION);
        this.DrawDutyChatRow();
        this.DrawDutyFlashRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader(STARTUP_INTEGRATION_SECTION);
        this.DrawResumeGameRow();
        this.DrawSystemMenuRow();
        this.DrawTitleScreenMenuRow();
        this.DrawSeasonalEventsRow();
        this.DrawMarketBoardRow();
        ImGuiHelpers.ScaledDummy(6f);
    }

    private static void DrawNotificationPositionRow()
    {
        const string LABEL = "调整位置";

        UIWidgets.SettingControlRow
        (
            "##notif_pos",
            NOTIFICATION_POS_TITLE,
            NOTIFICATION_POS_DESC,
            UIWidgets.GetButtonWidth(LABEL),
            width =>
            {
                if (UIWidgets.Button("##open_notif_pos", LABEL, width: width))
                    Service<NotificationManager>.Get().StartPositionChooser();
            }
        );
    }

    private void DrawChatTypeRow()
    {
        var currentValue = this.configuration.GeneralChatType;
        var currentIndex = Array.IndexOf(this.chatTypes, currentValue);

        if (currentIndex < 0)
        {
            currentValue = XivChatType.Debug;
            currentIndex = Array.IndexOf(this.chatTypes, currentValue);
        }

        UIWidgets.SettingControlRow
        (
            "##chat_type",
            CHAT_TYPE_TITLE,
            CHAT_TYPE_DESC,
            200f * UITheme.Scale,
            width =>
            {
                var nextIndex = currentIndex;
                if (!UIWidgets.Combo("##chat_type_combo", ref nextIndex, this.chatTypeLabels, width))
                    return;

                this.configuration.GeneralChatType = this.chatTypes[nextIndex];
                this.configuration.QueueSave();
            }
        );

        if (this.configuration.GeneralChatType != XivChatType.None)
            return;

        ImGuiHelpers.ScaledDummy(2f);
        UIWidgets.Notice("##chat_type_warn", NoticeTone.Warning, "请勿选择“None”，否则无法接收 Dalamud 常规消息。");
    }

    private void DrawWelcomeRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##welcome_msg",
                WELCOME_MSG_TITLE,
                WELCOME_MSG_DESC,
                this.configuration.PrintDalamudWelcomeMsg
            ))
            return;

        this.configuration.PrintDalamudWelcomeMsg = !this.configuration.PrintDalamudWelcomeMsg;
        this.configuration.QueueSave();
    }

    private void DrawWelcomePluginsRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##welcome_plugins",
                WELCOME_PLUGINS_TITLE,
                WELCOME_PLUGINS_DESC,
                this.configuration.PrintPluginsWelcomeMsg
            ))
            return;

        this.configuration.PrintPluginsWelcomeMsg = !this.configuration.PrintPluginsWelcomeMsg;
        this.configuration.QueueSave();
    }

    private void DrawDutyChatRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##duty_chat",
                DUTY_CHAT_TITLE,
                DUTY_CHAT_DESC,
                this.configuration.DutyFinderChatMessage
            ))
            return;

        this.configuration.DutyFinderChatMessage = !this.configuration.DutyFinderChatMessage;
        this.configuration.QueueSave();
    }

    private void DrawDutyFlashRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##duty_flash",
                DUTY_FLASH_TITLE,
                DUTY_FLASH_DESC,
                this.configuration.DutyFinderTaskbarFlash
            ))
            return;

        this.configuration.DutyFinderTaskbarFlash = !this.configuration.DutyFinderTaskbarFlash;
        this.configuration.QueueSave();
    }

    private void DrawResumeGameRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##resume_after_load",
                RESUME_GAME_TITLE,
                RESUME_GAME_DESC,
                this.configuration.IsResumeGameAfterPluginLoad
            ))
            return;

        this.configuration.IsResumeGameAfterPluginLoad = !this.configuration.IsResumeGameAfterPluginLoad;
        this.configuration.QueueSave();
    }

    private void DrawSystemMenuRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##system_menu",
                SYSTEM_MENU_TITLE,
                SYSTEM_MENU_DESC,
                this.configuration.DoButtonsSystemMenu
            ))
            return;

        this.configuration.DoButtonsSystemMenu = !this.configuration.DoButtonsSystemMenu;
        this.configuration.QueueSave();
    }

    private void DrawTitleScreenMenuRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##show_tsm",
                TITLE_MENU_TITLE,
                TITLE_MENU_DESC,
                this.configuration.ShowTsm
            ))
            return;

        this.configuration.ShowTsm = !this.configuration.ShowTsm;
        this.configuration.QueueSave();
    }

    private void DrawSeasonalEventsRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##seasonal_events",
                SEASONAL_EVENTS_TITLE,
                SEASONAL_EVENTS_DESC,
                this.configuration.AllowSeasonalEvents
            ))
            return;

        this.configuration.AllowSeasonalEvents = !this.configuration.AllowSeasonalEvents;
        this.configuration.QueueSave();
    }

    private void DrawMarketBoardRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##mb_collect",
                MARKET_BOARD_TITLE,
                MARKET_BOARD_DESC,
                this.configuration.IsMbCollect
            ))
            return;

        this.configuration.IsMbCollect = !this.configuration.IsMbCollect;
        this.configuration.QueueSave();
    }

    #region 常量

    private const string MESSAGES_SECTION            = "消息与通知";
    private const string DUTY_REMINDER_SECTION       = "副本提醒";
    private const string STARTUP_INTEGRATION_SECTION = "启动与集成";

    private const string CHAT_TYPE_TITLE        = "Dalamud 聊天频道";
    private const string CHAT_TYPE_DESC         = "Dalamud 及插件输出的常规消息会发送到的聊天频道。";
    private const string NOTIFICATION_POS_TITLE = "通知位置";
    private const string NOTIFICATION_POS_DESC  = "调整 Dalamud 通知窗口在屏幕上的出现位置。";
    private const string WELCOME_MSG_TITLE      = "发送登录欢迎消息";
    private const string WELCOME_MSG_DESC       = "登录时，发送 Dalamud 登录欢迎消息。";
    private const string WELCOME_PLUGINS_TITLE  = "欢迎消息包含已加载插件";
    private const string WELCOME_PLUGINS_DESC   = "登录时发送的 Dalamud 登录欢迎消息中将会同时输出所有已加载插件的名称。";
    private const string DUTY_CHAT_TITLE        = "进入副本时发送聊天栏消息";
    private const string DUTY_CHAT_DESC         = "进入副本时，发送一条聊天消息说明当前进入的副本。";
    private const string DUTY_FLASH_TITLE       = "任务准备出发时闪烁游戏任务栏图标";
    private const string DUTY_FLASH_DESC        = "副本任务准备出发时，高亮闪烁游戏在任务栏的图标以提醒。";
    private const string RESUME_GAME_TITLE      = "等待插件加载";
    private const string RESUME_GAME_DESC       = "首次加载全部插件完成前，暂时阻止游戏继续加载。";
    private const string SYSTEM_MENU_TITLE      = "在“系统”菜单中添加 Dalamud 相关条目";
    private const string SYSTEM_MENU_DESC       = "在“系统”菜单中添加“Dalamud 插件”与“Dalamud 设置”条目，以快捷打开“插件安装器”与“Dalamud 设置”界面。";
    private const string TITLE_MENU_TITLE       = "在标题界面显示菜单";
    private const string TITLE_MENU_DESC        = "允许在标题界面访问部分 Dalamud 与插件功能；关闭后会同时隐藏版本号。";
    private const string SEASONAL_EVENTS_TITLE  = "显示季节活动";
    private const string SEASONAL_EVENTS_DESC   = "Dalamud 与部分插件会在部分节日（如愚人节）期间展示特殊外观或执行特殊逻辑。";
    private const string MARKET_BOARD_TITLE     = "匿名上传市场数据";
    private const string MARKET_BOARD_DESC      = "浏览“市场布告板”时匿名上传市场数据至“Universalis”网站。\n※这些数据无法关联到上传者。";

    #endregion
}
