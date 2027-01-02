using System.Collections.Generic;
using System.Linq;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Internal.ReShadeHandling;
using Dalamud.Interface.Utility;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 其他与实验性设置页面。
/// </summary>
internal sealed class ExperimentalSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration  configuration;
    private readonly ReShadeHandlingMode[] reShadeModes;
    private readonly string[]              reShadeModeLabels;
    private readonly SettingsSearchEntry[] searchEntries;

    private int? editingMCPPort;

    /// <summary>
    /// Initializes a new instance of the <see cref="ExperimentalSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public ExperimentalSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration     = configuration;
        this.reShadeModes      = Enum.GetValues<ReShadeHandlingMode>();
        this.reShadeModeLabels = [.. this.reShadeModes.Select(GetReShadeModeLabel)];

        this.searchEntries =
        [
            new SettingsSearchEntry("开发者模式",        "解锁开发者专用的设置，更改后需要重启才能生效。",            "开发与调试", "developer dev mode",     this.DrawDevModeRow),
            new SettingsSearchEntry("MCP 调试服务器端口",  "设置 MCP 调试服务器监听端口并查看运行状态。",           "开发与调试", "mcp debug server port",  this.DrawMCPSection),
            new SettingsSearchEntry("窗口毛玻璃效果强度系数",  "控制插件窗口背景的毛玻璃效果强度（0 为禁用）。",           "渲染与兼容", "blur acrylic glass",     this.DrawBlurStrengthRow),
            new SettingsSearchEntry("ReShade 处理模式", "遇到 ReShade 兼容问题时切换处理策略，更改后需重启游戏生效。", "渲染与兼容", "reshade hook swapchain", this.DrawReShadeRow)
        ];
    }

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.Experimental;

    /// <inheritdoc/>
    public override string Title => "其他";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.Flask;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => this.searchEntries;

    /// <inheritdoc/>
    public override void Draw()
    {
        UIWidgets.SectionHeader("开发与调试");
        this.DrawDevModeRow();
        ImGuiHelpers.ScaledDummy(6f);
        this.DrawMCPSection();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("渲染与兼容");
        this.DrawBlurStrengthRow();
        ImGuiHelpers.ScaledDummy(4f);
        this.DrawReShadeRow();
        ImGuiHelpers.ScaledDummy(6f);
    }

    private static string GetReShadeModeLabel(ReShadeHandlingMode mode) => mode switch
    {
        ReShadeHandlingMode.Default                           => "默认模式",
        ReShadeHandlingMode.UnwrapReShade                     => "解包模式",
        ReShadeHandlingMode.ReShadeAddonPresent               => "ReShade Addon（当前状态）",
        ReShadeHandlingMode.ReShadeAddonReShadeOverlay        => "ReShade Addon（reshade_overlay）",
        ReShadeHandlingMode.HookReShadeDxgiSwapChainOnPresent => "Hook ReShade::DXGISwapChain::OnPresent",
        ReShadeHandlingMode.None                              => "不处理",
        _                                                     => "<无效值>"
    };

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
                "开发者模式",
                "解锁开发者专用的设置。",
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
            "MCP 调试服务器端口",
            "MCP 调试服务器监听的本地端口。",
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

    private void DrawBlurStrengthRow()
    {
        var strength = this.configuration.PluginUiBackgroundBlurStrength;

        UIWidgets.SettingControlRow
        (
            "##blur_strength",
            "窗口毛玻璃效果强度系数",
            "控制插件窗口背景的毛玻璃效果强度，设置为 0 以禁用。本效果需要各插件主动适配。",
            180f * UITheme.Scale,
            width =>
            {
                if (UIWidgets.SliderFloat("##blur_slider", ref strength, 0f, 10f, "%.1f", width))
                    this.configuration.PluginUiBackgroundBlurStrength = strength;

                if (ImGui.IsItemDeactivatedAfterEdit())
                    this.configuration.QueueSave();
            }
        );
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
            "ReShade 处理模式",
            "遇到与 ReShade 相关的问题时，可选择不同策略尝试解决。",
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
}
