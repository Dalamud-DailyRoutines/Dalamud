using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件方案一级管理页。
/// </summary>
internal sealed class ProfileManagerView
{
    private readonly ProfileService             profiles;
    private readonly DalamudConfiguration       configuration;
    private readonly ProfileAndFolderModalsView profileModals;
    private readonly Action<string>             showError;

    private bool   createBarOpen;
    private bool   focusCreateInput;
    private string createName = string.Empty;
    private Guid?  createSourceGUID;

    private Guid?  renamingProfileGUID;
    private bool   focusRenameInput;
    private string renamingName = string.Empty;

    private Guid?  confirmDeleteGUID;
    private double confirmDeleteUntil;

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileManagerView"/> class.
    /// </summary>
    /// <param name="profiles">方案与文件夹服务。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="profileModals">方案与文件夹弹窗视图。</param>
    /// <param name="showError">错误提示回调。</param>
    public ProfileManagerView
    (
        ProfileService             profiles,
        DalamudConfiguration       configuration,
        ProfileAndFolderModalsView profileModals,
        Action<string>             showError
    )
    {
        this.profiles      = profiles      ?? throw new ArgumentNullException(nameof(profiles));
        this.configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        this.profileModals = profileModals ?? throw new ArgumentNullException(nameof(profileModals));
        this.showError     = showError     ?? throw new ArgumentNullException(nameof(showError));
    }

    /// <summary>
    /// 重置临时编辑状态，打开安装器时调用。
    /// </summary>
    public void Reset()
    {
        this.createBarOpen       = false;
        this.focusCreateInput    = false;
        this.createName          = string.Empty;
        this.createSourceGUID    = null;
        this.renamingProfileGUID = null;
        this.focusRenameInput    = false;
        this.renamingName        = string.Empty;
        this.confirmDeleteGUID   = null;
        this.confirmDeleteUntil  = 0d;
    }

    /// <summary>
    /// 打开内联新建栏。
    /// </summary>
    /// <param name="sourceProfileGUID">复制来源方案 GUID；为空表示空白方案。</param>
    /// <param name="suggestedName">建议名称。</param>
    public void OpenCreate(Guid? sourceProfileGUID = null, string? suggestedName = null)
    {
        this.createBarOpen       = true;
        this.focusCreateInput    = true;
        this.createSourceGUID    = sourceProfileGUID;
        this.createName          = suggestedName ?? string.Empty;
        this.renamingProfileGUID = null;
        this.confirmDeleteGUID   = null;
    }

    /// <summary>
    /// 绘制插件方案管理页。
    /// </summary>
    public void Draw()
    {
        using var id       = ImRaii.PushId("XlProfileManagerView"u8);
        var       overview = this.profiles.GetProfileOverview();

        if (this.confirmDeleteGUID.HasValue && ImGui.GetTime() > this.confirmDeleteUntil)
            this.confirmDeleteGUID = null;

        this.DrawTitle(overview);

        if (this.createBarOpen)
        {
            this.DrawCreateBar(overview);
            ImGuiHelpers.ScaledDummy(6f);
        }

        using var scroll = ImRaii.Child("##XlProfileManagerScroll"u8, new Vector2(-1f, -1f), false);
        if (!scroll)
            return;

        this.DrawProfileList(overview);

        if (overview.CurrentCharacterContentID != 0 || overview.Bindings.Count > 0)
        {
            ImGuiHelpers.ScaledDummy(12f);
            this.DrawCharacterBindingsSection(overview);
        }
    }

    private static string FormatCharacterLabel(ulong contentID, string? name, string? server)
    {
        if (string.IsNullOrWhiteSpace(name))
            return $"角色 {contentID}";

        return string.IsNullOrWhiteSpace(server) ?
                   name :
                   $"{name}@{server}";
    }

    private static void DrawStatusDot(ImDrawListPtr drawList, Vector2 center, Vector4 color, bool filled)
    {
        var radius = 3.5f * InstallerTheme.Scale;

        if (filled)
            drawList.AddCircleFilled(center, radius, InstallerTheme.U32(color), 16);
        else
            drawList.AddCircle(center, radius, InstallerTheme.U32(color), 16, 1.5f * InstallerTheme.Scale);
    }

    private void DrawTitle(ProfileOverview overview)
    {
        var start = ImGui.GetCursorScreenPos();
        var width = ImGui.GetContentRegionAvail().X;
        var x     = start.X + width;

        const string NEW_LABEL = "新建方案";
        var          btnWidth  = InstallerWidgets.GetButtonWidth(NEW_LABEL, FontAwesomeIcon.Plus);
        x -= btnWidth;
        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = x
            }
        );

        if (InstallerWidgets.Button("##open_create_profile", NEW_LABEL, ButtonKind.Primary, FontAwesomeIcon.Plus, !overview.IsBusy))
        {
            if (this.createBarOpen)
                this.createBarOpen = false;
            else
                this.OpenCreate(overview.ActiveProfileGUID);
        }

        ImGui.SetCursorScreenPos(start);
        InstallerWidgets.PageTitle("插件方案", overview.Profiles.Count.ToString(), MathF.Max(1f, x - start.X - (8f * InstallerTheme.Scale)));
        ImGuiHelpers.ScaledDummy(2f);
    }

    private void DrawCreateBar(ProfileOverview overview)
    {
        var scale      = InstallerTheme.Scale;
        var gap        = 6f  * scale;
        var padding    = 10f * scale;
        var availWidth = ImGui.GetContentRegionAvail().X;
        var barHeight  = InstallerTheme.ControlHeight + (padding * 2f);
        var min        = ImGui.GetCursorScreenPos();
        var max        = min + new Vector2(availWidth, barHeight);
        var drawList   = ImGui.GetWindowDrawList();

        drawList.AddRectFilled(min, max, InstallerTheme.U32(InstallerTheme.Raised), InstallerTheme.Rounding);

        var innerY     = min.Y + padding;
        var innerLeft  = min.X + padding;
        var innerRight = max.X - padding;

        const string CREATE_LABEL = "创建";
        var          closeW       = InstallerWidgets.IconButtonSize;
        var          createW      = InstallerWidgets.GetButtonWidth(CREATE_LABEL);
        var          sourceW      = MathF.Min(170f * scale, MathF.Max(110f * scale, availWidth * 0.28f));
        var          inputW       = MathF.Max(100f * scale, innerRight - innerLeft - sourceW - createW - closeW - (gap * 3f));

        ImGui.SetCursorScreenPos(new Vector2(innerLeft, innerY));
        ImGui.SetNextItemWidth(inputW);

        if (this.focusCreateInput)
        {
            ImGui.SetKeyboardFocusHere();
            this.focusCreateInput = false;
        }

        bool submitted;
        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
            submitted = ImGui.InputTextWithHint("##create_profile_name", "方案名称", ref this.createName, 128, ImGuiInputTextFlags.EnterReturnsTrue);

        if (ImGui.IsItemFocused() && ImGui.IsKeyPressed(ImGuiKey.Escape))
            this.createBarOpen = false;

        ImGui.SetCursorScreenPos(new Vector2(innerLeft + inputW + gap, innerY));
        ImGui.SetNextItemWidth(sourceW);
        var sourceLabel = "空白方案";

        if (this.createSourceGUID is { } sourceGUID)
        {
            var matched = overview.Profiles.FirstOrDefault(p => p.GUID == sourceGUID);
            if (matched != null)
                sourceLabel = $"复制：{matched.Name}";
            else
                this.createSourceGUID = null;
        }

        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
        using (var combo = ImRaii.Combo("##create_source", sourceLabel))
        {
            if (combo)
            {
                if (ImGui.Selectable("空白方案", !this.createSourceGUID.HasValue))
                    this.createSourceGUID = null;

                foreach (var profile in overview.Profiles)
                {
                    if (ImGui.Selectable($"复制：{profile.Name}", this.createSourceGUID == profile.GUID))
                        this.createSourceGUID = profile.GUID;
                }
            }
        }

        var canSubmit = !string.IsNullOrWhiteSpace(this.createName) && !overview.IsBusy;
        ImGui.SetCursorScreenPos(new Vector2(innerLeft + inputW + sourceW + (gap * 2f), innerY));
        submitted |= InstallerWidgets.Button
        (
            "##confirm_create_profile",
            CREATE_LABEL,
            canSubmit ?
                ButtonKind.Primary :
                ButtonKind.Secondary,
            enabled: canSubmit
        );

        ImGui.SetCursorScreenPos(new Vector2(innerRight - closeW, innerY));
        if (InstallerWidgets.IconButton("##cancel_create_profile", FontAwesomeIcon.Times, "取消", InstallerTheme.TextMuted))
            this.createBarOpen = false;

        if (submitted && canSubmit)
        {
            // 仅复制当前方案时立即切换，此时不会改变任何插件的运行状态；其余情况由用户自行点击“切换”
            var result = this.profiles.CreateProfile(this.createName.Trim(), this.createSourceGUID, this.createSourceGUID == overview.ActiveProfileGUID);

            if (result.Success)
            {
                this.createBarOpen    = false;
                this.createName       = string.Empty;
                this.createSourceGUID = null;
            }
            else if (!string.IsNullOrEmpty(result.ErrorMessage))
                this.showError(result.ErrorMessage);
        }

        ImGui.SetCursorScreenPos(min);
        ImGui.Dummy(new Vector2(availWidth, barHeight));
    }

    private void DrawProfileList(ProfileOverview overview)
    {
        var bindingsByProfile = new Dictionary<Guid, List<string>>();

        foreach (var binding in overview.Bindings)
        {
            if (!bindingsByProfile.TryGetValue(binding.ProfileGUID, out var list))
            {
                list                                   = [];
                bindingsByProfile[binding.ProfileGUID] = list;
            }

            list.Add(FormatCharacterLabel(binding.ContentID, binding.DisplayName, binding.ServerName));
        }

        foreach (var profile in overview.Profiles)
        {
            using var id = ImRaii.PushId(profile.GUID.ToString("N"));
            bindingsByProfile.TryGetValue(profile.GUID, out var boundChars);
            this.DrawProfileRow(profile, overview.IsBusy, boundChars);
        }
    }

    private void DrawProfileRow(ProfileItem profile, bool isBusy, IReadOnlyList<string>? boundCharacters)
    {
        var scale     = InstallerTheme.Scale;
        var drawList  = ImGui.GetWindowDrawList();
        var min       = ImGui.GetCursorScreenPos();
        var rowHeight = MathF.Round(MathF.Max(InstallerTheme.ByDensity(50f, 38f) * scale, InstallerTheme.ControlHeight + (12f * scale)));
        var size      = new Vector2(ImGui.GetContentRegionAvail().X, rowHeight);
        var max       = min + size;
        var centerY   = MathF.Round(min.Y + (size.Y * 0.5f));
        var controlY  = centerY - (InstallerTheme.ControlHeight * 0.5f);
        var textY     = centerY - (ImGui.GetTextLineHeight()    * 0.5f);

        var isHovered = ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByActiveItem) &&
                        ImGui.IsMouseHoveringRect(min, max);

        if (profile.IsActive)
        {
            drawList.AddRectFilled(min + new Vector2(0f, scale), max - new Vector2(0f, scale), InstallerTheme.U32(InstallerTheme.Selected), InstallerTheme.Rounding);
            drawList.AddRectFilled
            (
                min + new Vector2(0f, 5f * scale),
                new Vector2(min.X + (3f * scale), max.Y - (5f * scale)),
                InstallerTheme.U32(InstallerTheme.AccentText),
                1.5f * scale
            );
        }
        else if (isHovered)
        {
            drawList.AddRectFilled(min + new Vector2(0f, scale), max - new Vector2(0f, scale), InstallerTheme.U32(InstallerTheme.RowHover), InstallerTheme.Rounding);
        }

        // 右侧固定列宽操作区：更多 / 删除 / 重命名 / 复制 / 切换
        var btnSize = InstallerWidgets.IconButtonSize;
        var gap     = 4f * scale;
        var x       = max.X - (10f * scale);

        // 槽位 5：更多菜单（仅激活方案提供“将已启用插件保存为文件夹”）
        x -= btnSize;
        ImGui.SetCursorScreenPos(new Vector2(x, controlY));
        this.DrawProfileMoreMenu(profile, isBusy);

        // 槽位 4：删除（默认方案留空占位，保持对齐）
        x -= btnSize + gap;

        if (!profile.IsDefault)
        {
            ImGui.SetCursorScreenPos(new Vector2(x, controlY));
            var isConfirming = this.confirmDeleteGUID == profile.GUID;

            if (InstallerWidgets.IconButton
                (
                    "##delete",
                    isConfirming ?
                        FontAwesomeIcon.Check :
                        FontAwesomeIcon.TrashAlt,
                    isConfirming ?
                        "再次点击确认删除" :
                        "删除方案",
                    InstallerTheme.Error,
                    !isBusy,
                    selected: isConfirming,
                    filled: isConfirming
                ))
            {
                if (isConfirming)
                {
                    this.confirmDeleteGUID = null;
                    this.Report(this.profiles.DeleteProfile(profile.GUID));
                }
                else
                {
                    this.confirmDeleteGUID  = profile.GUID;
                    this.confirmDeleteUntil = ImGui.GetTime() + DELETE_CONFIRM_SECONDS;
                }
            }
        }

        // 槽位 3：重命名（默认方案留空占位）
        x -= btnSize + gap;

        if (!profile.IsDefault)
        {
            ImGui.SetCursorScreenPos(new Vector2(x, controlY));
            var isRenamingThis = this.renamingProfileGUID == profile.GUID;

            if (InstallerWidgets.IconButton
                (
                    "##rename",
                    FontAwesomeIcon.Pen,
                    "重命名",
                    isRenamingThis ?
                        InstallerTheme.AccentText :
                        InstallerTheme.TextMuted,
                    selected: isRenamingThis
                ))
            {
                if (isRenamingThis)
                    this.renamingProfileGUID = null;
                else
                {
                    this.renamingProfileGUID = profile.GUID;
                    this.renamingName        = profile.Name;
                    this.focusRenameInput    = true;
                    this.confirmDeleteGUID   = null;
                }
            }
        }

        // 槽位 2：复制
        x -= btnSize + gap;
        ImGui.SetCursorScreenPos(new Vector2(x, controlY));
        if (InstallerWidgets.IconButton("##clone", FontAwesomeIcon.Copy, "复制方案", InstallerTheme.TextMuted, !isBusy))
            this.OpenCreate(profile.GUID, $"{profile.Name} 副本");

        // 槽位 1：切换按钮（激活项留空占位，由左侧“当前”徽章表达）
        const string SWITCH_LABEL = "切换";
        var          switchW      = InstallerWidgets.GetButtonWidth(SWITCH_LABEL);
        x -= switchW + (8f * scale);

        if (!profile.IsActive)
        {
            ImGui.SetCursorScreenPos(new Vector2(x, controlY));
            if (InstallerWidgets.Button("##switch", SWITCH_LABEL, enabled: !isBusy, width: switchW))
                this.Report(this.profiles.SwitchProfile(profile.GUID));
        }

        var contentLeft  = min.X + (14f * scale);
        var contentRight = x     - (12f * scale);

        if (this.renamingProfileGUID == profile.GUID)
        {
            this.DrawInlineRename(profile, contentLeft, contentRight, controlY);
        }
        else
        {
            DrawProfileRowInfo(profile, boundCharacters, contentLeft, contentRight, textY, drawList);

            // 点击左侧信息区同样可直接切换（非激活行）
            if (!profile.IsActive && !isBusy)
            {
                ImGui.SetCursorScreenPos(min);
                if (ImGui.InvisibleButton("##row_switch", new Vector2(MathF.Max(1f, contentRight - min.X), rowHeight)))
                    this.Report(this.profiles.SwitchProfile(profile.GUID));
            }
        }

        ImGui.SetCursorScreenPos(min);
        ImGui.Dummy(size);
    }

    private void DrawInlineRename(ProfileItem profile, float left, float right, float controlY)
    {
        var scale  = InstallerTheme.Scale;
        var gap    = 4f * scale;
        var btnW   = InstallerWidgets.IconButtonSize;
        var inputW = MathF.Max(80f * scale, right - left - (btnW * 2f) - (gap * 2f));

        ImGui.SetCursorScreenPos(new Vector2(left, controlY));
        ImGui.SetNextItemWidth(inputW);

        if (this.focusRenameInput)
        {
            ImGui.SetKeyboardFocusHere();
            this.focusRenameInput = false;
        }

        bool submitted;
        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
            submitted = ImGui.InputText("##rename_input", ref this.renamingName, 128, ImGuiInputTextFlags.EnterReturnsTrue | ImGuiInputTextFlags.AutoSelectAll);

        if (ImGui.IsItemFocused() && ImGui.IsKeyPressed(ImGuiKey.Escape))
        {
            this.renamingProfileGUID = null;
            return;
        }

        var canSave = !string.IsNullOrWhiteSpace(this.renamingName);
        ImGui.SetCursorScreenPos(new Vector2(left + inputW + gap, controlY));
        submitted |= InstallerWidgets.IconButton("##save_rename", FontAwesomeIcon.Check, "保存", InstallerTheme.AccentText, canSave);

        ImGui.SetCursorScreenPos(new Vector2(left + inputW + btnW + (gap * 2f), controlY));

        if (InstallerWidgets.IconButton("##cancel_rename", FontAwesomeIcon.Times, "取消", InstallerTheme.TextMuted))
        {
            this.renamingProfileGUID = null;
            return;
        }

        if (submitted && canSave)
        {
            var nextName = this.renamingName.Trim();
            this.renamingProfileGUID = null;
            if (!string.Equals(nextName, profile.Name, StringComparison.Ordinal))
                this.Report(this.profiles.RenameProfile(profile.GUID, nextName));
        }
    }

    private static void DrawProfileRowInfo
    (
        ProfileItem            profile,
        IReadOnlyList<string>? boundCharacters,
        float                  left,
        float                  right,
        float                  textY,
        ImDrawListPtr          drawList
    )
    {
        var scale     = InstallerTheme.Scale;
        var cursorX   = left;
        var countText = $"{profile.EnabledPluginCount}个已启用";
        var countW    = ImGui.CalcTextSize(countText).X;

        var activeBadgeWidth = profile.IsActive ?
                                   InstallerWidgets.GetBadgeWidth("当前") :
                                   0f;
        var activeBadgeW = profile.IsActive ?
                               activeBadgeWidth + (8f * scale) :
                               0f;

        string? charChipText  = null;
        var     charChipWidth = 0f;
        var     charChipW     = 0f;

        if (boundCharacters is { Count: > 0 })
        {
            charChipText = boundCharacters.Count == 1 ?
                               boundCharacters[0] :
                               $"{boundCharacters[0]} +{boundCharacters.Count - 1}";
            charChipWidth = InstallerWidgets.GetBadgeWidth(charChipText);
            charChipW     = charChipWidth + (8f * scale);
        }

        var reservedW = activeBadgeW + countW + (10f                                           * scale);
        var showChip  = charChipText != null && right - cursorX - reservedW - charChipW >= 80f * scale;
        if (showChip)
            reservedW += charChipW;

        var name = InstallerText.Fit(profile.Name, MathF.Max(40f * scale, right - cursorX - reservedW));
        drawList.AddText
        (
            new Vector2(cursorX, textY),
            InstallerTheme.U32
            (
                profile.IsActive ?
                    InstallerTheme.Text :
                    InstallerTheme.TextSecondary
            ),
            name.Text ?? string.Empty
        );
        cursorX += name.Width + (8f * scale);

        if (profile.IsActive)
        {
            InstallerWidgets.DrawBadge(drawList, "当前", InstallerTheme.AccentText, new Vector2(cursorX, textY));
            cursorX += activeBadgeWidth + (8f * scale);
        }

        drawList.AddText(new Vector2(cursorX, textY), InstallerTheme.U32(InstallerTheme.TextMuted), countText);
        cursorX += countW + (8f * scale);

        if (showChip && charChipText != null)
        {
            var chipPos = new Vector2(cursorX, textY);
            InstallerWidgets.DrawBadge(drawList, charChipText, InstallerTheme.TextSecondary, chipPos);
            var chipMin = chipPos - new Vector2(0f,            scale);
            var chipMax = chipPos + new Vector2(charChipWidth, ImGui.GetTextLineHeight() + scale);

            if (ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByActiveItem) &&
                ImGui.IsMouseHoveringRect(chipMin, chipMax)                           &&
                boundCharacters is { Count: > 1 })
            {
                ImGui.SetTooltip(string.Join('\n', boundCharacters));
            }
        }
    }

    private void DrawProfileMoreMenu(ProfileItem profile, bool isBusy)
    {
        const string POPUP_ID = "##profile_more";

        if (!profile.IsActive)
            return;

        if (InstallerWidgets.IconButton("##more", FontAwesomeIcon.EllipsisH, "更多操作", InstallerTheme.TextMuted, !isBusy))
            ImGui.OpenPopup(POPUP_ID);

        using var menuStyle = InstallerWidgets.PushMenuStyle();
        using var popup     = ImRaii.Popup(POPUP_ID, ImGuiWindowFlags.AlwaysAutoResize);
        if (!popup)
            return;

        if (ImGui.MenuItem("将已启用插件保存为文件夹……"))
        {
            var profileName = profile.Name;
            this.profileModals.ShowTextPrompt
            (
                "保存为文件夹",
                profileName,
                "创建",
                name =>
                {
                    var res = this.profiles.CreateFolderFromActiveProfile(name);

                    if (res.Success)
                    {
                        this.configuration.PluginListGroupMode = PluginGroupMode.ByFolder;
                        this.configuration.QueueSave();
                    }
                    else if (!string.IsNullOrEmpty(res.ErrorMessage))
                        this.showError(res.ErrorMessage);
                }
            );
        }
    }

    private void DrawCharacterBindingsSection(ProfileOverview overview)
    {
        var drawList = ImGui.GetWindowDrawList();
        var width    = ImGui.GetContentRegionAvail().X;
        var lineY    = MathF.Round(ImGui.GetCursorScreenPos().Y);
        drawList.AddRectFilled
        (
            new Vector2(ImGui.GetCursorScreenPos().X,         lineY),
            new Vector2(ImGui.GetCursorScreenPos().X + width, lineY + 1f),
            InstallerTheme.U32(InstallerTheme.Divider)
        );
        ImGuiHelpers.ScaledDummy(8f);

        InstallerWidgets.SectionTitle("角色自动切换");
        ImGuiHelpers.ScaledDummy(4f);

        if (overview.CurrentCharacterContentID != 0)
            this.DrawCurrentCharacterRow(overview);

        foreach (var binding in overview.Bindings)
        {
            if (binding.ContentID == overview.CurrentCharacterContentID)
                continue;

            using var id = ImRaii.PushId($"bind_{binding.ContentID}");
            this.DrawOfflineCharacterRow(binding, overview.Profiles);
        }
    }

    private void DrawCurrentCharacterRow(ProfileOverview overview)
    {
        var bound = overview.Bindings.FirstOrDefault(b => b.ContentID == overview.CurrentCharacterContentID);
        var label = FormatCharacterLabel(overview.CurrentCharacterContentID, overview.CurrentCharacterName, overview.CurrentCharacterServerName);

        DrawCharacterRowCore
        (
            label,
            true,
            bound?.ProfileGUID,
            bound?.ProfileName ?? UNBOUND_LABEL,
            overview.Profiles,
            profileGUID =>
            {
                this.Report
                (
                    profileGUID.HasValue ?
                        this.profiles.BindCharacter
                        (
                            overview.CurrentCharacterContentID,
                            overview.CurrentCharacterName       ?? string.Empty,
                            overview.CurrentCharacterServerName ?? string.Empty,
                            profileGUID.Value
                        ) :
                        this.profiles.UnbindCharacter(overview.CurrentCharacterContentID)
                );
            },
            false
        );
    }

    private void DrawOfflineCharacterRow(CharacterProfileBindingItem binding, IReadOnlyList<ProfileItem> profileList)
    {
        var label = FormatCharacterLabel(binding.ContentID, binding.DisplayName, binding.ServerName);

        DrawCharacterRowCore
        (
            label,
            false,
            binding.ProfileGUID,
            binding.ProfileName,
            profileList,
            profileGUID =>
            {
                this.Report
                (
                    profileGUID.HasValue ?
                        this.profiles.BindCharacter(binding.ContentID, binding.DisplayName, binding.ServerName, profileGUID.Value) :
                        this.profiles.UnbindCharacter(binding.ContentID)
                );
            },
            true
        );
    }

    private static void DrawCharacterRowCore
    (
        string                     characterLabel,
        bool                       isOnline,
        Guid?                      boundProfileGUID,
        string                     currentComboLabel,
        IReadOnlyList<ProfileItem> profileList,
        Action<Guid?>              onChanged,
        bool                       showUnbindButton
    )
    {
        var scale     = InstallerTheme.Scale;
        var drawList  = ImGui.GetWindowDrawList();
        var min       = ImGui.GetCursorScreenPos();
        var rowHeight = InstallerTheme.ControlHeight + (8f * scale);
        var size      = new Vector2(ImGui.GetContentRegionAvail().X, rowHeight);
        var max       = min + size;
        var centerY   = MathF.Round(min.Y + (size.Y * 0.5f));
        var controlY  = centerY - (InstallerTheme.ControlHeight * 0.5f);
        var textY     = centerY - (ImGui.GetTextLineHeight()    * 0.5f);

        if (ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByActiveItem) && ImGui.IsMouseHoveringRect(min, max))
            drawList.AddRectFilled(min, max, InstallerTheme.U32(InstallerTheme.RowHover), InstallerTheme.Rounding);

        var unbindW = InstallerWidgets.IconButtonSize;
        var gap     = 6f * scale;
        var comboW  = MathF.Min(200f * scale, MathF.Max(140f * scale, size.X * 0.34f));
        var rightX  = max.X - (10f * scale);

        // 右侧固定对齐：解绑按钮（在线行留空占位）+ 方案下拉框
        rightX -= unbindW;

        if (showUnbindButton)
        {
            ImGui.SetCursorScreenPos(new Vector2(rightX, controlY));
            if (InstallerWidgets.IconButton("##unbind", FontAwesomeIcon.Times, "解除绑定", InstallerTheme.TextMuted))
                onChanged(null);
        }

        rightX -= comboW + gap;
        ImGui.SetCursorScreenPos(new Vector2(rightX, controlY));
        ImGui.SetNextItemWidth(comboW);

        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
        using (var combo = ImRaii.Combo("##char_profile_combo", currentComboLabel))
        {
            if (combo)
            {
                if (ImGui.Selectable(UNBOUND_LABEL, !boundProfileGUID.HasValue))
                    onChanged(null);

                foreach (var profile in profileList)
                {
                    if (ImGui.Selectable(profile.Name, boundProfileGUID == profile.GUID))
                        onChanged(profile.GUID);
                }
            }
        }

        // 左侧：在线状态圆点 + 角色名
        var dotX = min.X + (16f * scale);
        DrawStatusDot
        (
            drawList,
            new Vector2(dotX, centerY),
            isOnline ?
                InstallerTheme.Success :
                InstallerTheme.TextMuted,
            isOnline
        );

        var textLeft = dotX + (12f * scale);
        var fitted   = InstallerText.Fit(characterLabel, MathF.Max(40f * scale, rightX - textLeft - (12f * scale)));
        drawList.AddText
        (
            new Vector2(textLeft, textY),
            InstallerTheme.U32
            (
                isOnline ?
                    InstallerTheme.Text :
                    InstallerTheme.TextSecondary
            ),
            fitted.Text ?? string.Empty
        );

        ImGui.SetCursorScreenPos(min);
        ImGui.Dummy(size);
    }

    private void Report(CommandResult result)
    {
        if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
            this.showError(result.ErrorMessage);
    }

    #region 常量

    private const double DELETE_CONFIRM_SECONDS = 3.0;
    private const string UNBOUND_LABEL          = "不自动切换";

    #endregion
}
