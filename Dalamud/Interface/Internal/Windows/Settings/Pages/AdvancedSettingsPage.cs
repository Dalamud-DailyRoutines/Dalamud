using System.Collections.Generic;
using System.Linq;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Internal.ReShadeHandling;
using Dalamud.Interface.Utility;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 高级设置页面，包含开发调试、图形兼容与诊断信息。
/// </summary>
internal sealed class AdvancedSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration  configuration;
    private readonly ReShadeHandlingMode[] reShadeModes;
    private readonly string[]              reShadeModeLabels;
    private readonly SettingsSearchEntry[] searchEntries;

    private int? editingMCPPort;

    /// <summary>
    /// Initializes a new instance of the <see cref="AdvancedSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public AdvancedSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration     = configuration;
        this.reShadeModes      = Enum.GetValues<ReShadeHandlingMode>();
        this.reShadeModeLabels = [.. this.reShadeModes.Select(GetReShadeModeLabel)];

        this.searchEntries =
        [
            new SettingsSearchEntry
            (
                DEV_MODE_TITLE,
                DEV_MODE_DESC,
                DEV_DEBUG_SECTION,
                "developer dev mode",
                this.DrawDevModeRow
            ),
            new SettingsSearchEntry
            (
                MCP_PORT_TITLE,
                MCP_PORT_DESC,
                DEV_DEBUG_SECTION,
                "mcp debug server port",
                this.DrawMCPSection
            ),
            new SettingsSearchEntry
            (
                RESHADE_TITLE,
                RESHADE_DESC,
                GRAPHICS_COMPAT_SECTION,
                "reshade hook swapchain",
                this.DrawReShadeRow
            ),
            new SettingsSearchEntry
            (
                MEMORY_USAGE_TITLE,
                null,
                DIAGNOSTICS_SECTION,
                "memory gc 内存占用",
                DrawMemoryUsageRow
            )
        ];
    }

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.Advanced;

    /// <inheritdoc/>
    public override string Title => "高级";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.Wrench;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => this.searchEntries;

    /// <inheritdoc/>
    public override void Draw()
    {
        UIWidgets.SectionHeader(DEV_DEBUG_SECTION);
        this.DrawDevModeRow();
        ImGuiHelpers.ScaledDummy(6f);
        this.DrawMCPSection();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader(GRAPHICS_COMPAT_SECTION);
        this.DrawReShadeRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader(DIAGNOSTICS_SECTION);
        DrawMemoryUsageRow();
        ImGuiHelpers.ScaledDummy(6f);
    }

    private static string GetReShadeModeLabel(ReShadeHandlingMode mode) => mode switch
    {
        ReShadeHandlingMode.Default                           => "默认模式",
        ReShadeHandlingMode.UnwrapReShade                     => "解包模式",
        ReShadeHandlingMode.ReShadeAddonPresent               => "ReShade Addon（reshade_present）",
        ReShadeHandlingMode.ReShadeAddonReShadeOverlay        => "ReShade Addon（reshade_overlay）",
        ReShadeHandlingMode.HookReShadeDxgiSwapChainOnPresent => "挂钩 ReShade::DXGISwapChain::OnPresent",
        ReShadeHandlingMode.None                              => "不处理",
        _                                                     => "<无效值>"
    };

    private static void DrawMemoryUsageRow()
    {
        var formatted = Util.FormatBytes(GC.GetTotalMemory(false));
        UIWidgets.SettingControlRow
        (
            "##memory_usage",
            MEMORY_USAGE_TITLE,
            null,
            ImGui.CalcTextSize(formatted).X,
            _ => UIWidgets.InlineText(formatted, UITheme.Text)
        );
    }

    private string? GetReShadeWarning(ReShadeHandlingMode mode)
    {
        var warning = string.Empty;

        if (mode is not (ReShadeHandlingMode.UnwrapReShade or ReShadeHandlingMode.None) &&
            this.configuration.SwapChainHookMode != SwapChainHelper.HookMode.ByteCode)
            warning = "当前选项将被忽略且不会执行特殊 ReShade 处理，因为启用了 SwapChain vtable Hook 模式。";

        if (ReShadeAddonInterface.ReShadeIsSignedByReShade)
        {
            if (warning.Length > 0)
                warning += "\n";
            warning += "当前安装的 ReShade 版本不支持完整 Addon 功能，可能与 Dalamud 或游戏存在兼容性问题。\n请下载并安装支持完整 Addon 功能的 ReShade 版本。";
        }

        return warning.Length > 0 ?
                   warning :
                   null;
    }

    private void DrawDevModeRow()
    {
        var enabled = this.configuration.DevMode ?? false;

        if (!UIWidgets.SettingToggleRow
            (
                "##dev_mode",
                DEV_MODE_TITLE,
                DEV_MODE_DESC,
                enabled,
                badge: "重启生效",
                badgeColor: UITheme.Warning
            ))
            return;

        this.configuration.DevMode = !enabled;
        this.configuration.QueueSave();
    }

    private void DrawMCPSection()
    {
        var isRunning = MCPRuntime.IsRunning;
        var badgeLabel = isRunning ?
                             "运行中" :
                             "未监听";
        var badgeColor = isRunning ?
                             UITheme.Success :
                             UITheme.TextMuted;

        UIWidgets.SettingControlRow
        (
            "##mcp_port",
            MCP_PORT_TITLE,
            MCP_PORT_DESC,
            150f * UITheme.Scale,
            width =>
            {
                var port = this.editingMCPPort ?? this.configuration.MCPPort;
                if (UIWidgets.InputInt("##mcp_port_input", ref port, 0, 65535, width, out var committed))
                    this.editingMCPPort = port;

                if (!committed)
                    return;

                this.configuration.MCPPort = this.editingMCPPort ?? port;
                this.editingMCPPort        = null;
                this.configuration.QueueSave();
            },
            badgeLabel,
            badgeColor
        );

        ImGuiHelpers.ScaledDummy(2f);

        if (isRunning)
        {
            var endpoint = $"http://127.0.0.1:{MCPRuntime.Port}/mcp/";
            if (UIWidgets.KeyValue("监听地址", endpoint, "点击复制监听地址"))
                UIClipboard.Copy(endpoint, "MCP 监听地址");
            return;
        }

        var errorText = MCPRuntime.LastError is { } error ?
                            $"未在监听，启动失败原因：{error}" :
                            "MCP 调试服务器当前未在监听。";
        var tone = MCPRuntime.LastError != null ?
                       NoticeTone.Error :
                       NoticeTone.Info;

        if (UIWidgets.Notice("##mcp_status", tone, errorText, new NoticeAction("重试启动")) == 0)
            Service<MCPHost>.GetNullable()?.RetryStart();
    }

    private void DrawReShadeRow()
    {
        var currentMode  = this.configuration.ReShadeHandlingMode;
        var currentIndex = Array.IndexOf(this.reShadeModes, currentMode);

        if (currentIndex < 0)
        {
            currentMode  = ReShadeHandlingMode.Default;
            currentIndex = Array.IndexOf(this.reShadeModes, currentMode);
        }

        UIWidgets.SettingControlRow
        (
            "##reshade_mode",
            RESHADE_TITLE,
            RESHADE_DESC,
            240f * UITheme.Scale,
            width =>
            {
                var nextIndex = currentIndex;
                if (!UIWidgets.Combo("##reshade_combo", ref nextIndex, this.reShadeModeLabels, width))
                    return;

                this.configuration.ReShadeHandlingMode = this.reShadeModes[nextIndex];
                this.configuration.QueueSave();
            },
            "重启生效",
            UITheme.Warning
        );

        var warning = this.GetReShadeWarning(this.configuration.ReShadeHandlingMode);
        if (warning == null)
            return;

        ImGuiHelpers.ScaledDummy(2f);
        UIWidgets.Notice("##reshade_warn", NoticeTone.Warning, warning);
    }

    #region 常量

    private const string DEV_DEBUG_SECTION       = "开发与调试";
    private const string GRAPHICS_COMPAT_SECTION = "图形与兼容";
    private const string DIAGNOSTICS_SECTION     = "诊断信息";

    private const string DEV_MODE_TITLE     = "开发者模式";
    private const string DEV_MODE_DESC      = "解锁开发者专用的设置。";
    private const string MCP_PORT_TITLE     = "MCP 调试服务器端口";
    private const string MCP_PORT_DESC      = "MCP 调试服务器监听的本地端口。";
    private const string RESHADE_TITLE      = "ReShade 处理模式";
    private const string RESHADE_DESC       = "遇到与 ReShade 相关的问题时，可尝试选择不同的策略以解决。";
    private const string MEMORY_USAGE_TITLE = "Dalamud 与插件总内存占用";

    #endregion
}
