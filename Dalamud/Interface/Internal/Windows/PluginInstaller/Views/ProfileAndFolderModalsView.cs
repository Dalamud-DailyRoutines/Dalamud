using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 方案管理、文件夹命名与分享码导入等轻量模态弹窗视图。
/// </summary>
internal sealed class ProfileAndFolderModalsView
{
    private readonly string         ownerWindowName;
    private readonly ProfileService profiles;
    private readonly Action<string> showError;

    // 通用文本输入弹窗状态
    private bool            textPromptOpen;
    private bool            openTextPromptNextFrame;
    private string          textPromptTitle        = string.Empty;
    private string          textPromptConfirmLabel = string.Empty;
    private string          textPromptValue        = string.Empty;
    private Action<string>? textPromptOnConfirm;

    // 导入分享码弹窗状态
    private          bool                       importModalOpen;
    private          bool                       openImportModalNextFrame;
    private          string                     importShareCode      = string.Empty;
    private          string                     importFolderName     = string.Empty;
    private          bool                       importInstallMissing = true;
    private          ShareBundleImportPreview?  importPreview;
    private          string?                    importError;
    private readonly Dictionary<string, string> importSelectedSources = new(StringComparer.OrdinalIgnoreCase);

    // 文件夹缺失插件补装弹窗状态
    private          bool                               missingModalOpen;
    private          bool                               openMissingModalNextFrame;
    private          Guid                               missingFolderGUID;
    private          string                             missingFolderName      = string.Empty;
    private          IReadOnlyList<MissingFolderPlugin> missingPlugins         = [];
    private readonly Dictionary<string, string>         missingSelectedSources = new(StringComparer.OrdinalIgnoreCase);

    // 管理方案弹窗状态
    private bool manageProfilesOpen;
    private bool openManageProfilesNextFrame;

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileAndFolderModalsView"/> class.
    /// </summary>
    /// <param name="ownerWindowName">宿主窗口名称。</param>
    /// <param name="profiles">方案与文件夹服务。</param>
    /// <param name="showError">错误提示回调。</param>
    public ProfileAndFolderModalsView(string ownerWindowName, ProfileService profiles, Action<string> showError)
    {
        this.ownerWindowName = ownerWindowName;
        this.profiles        = profiles ?? throw new ArgumentNullException(nameof(profiles));
        this.showError       = showError;
    }

    /// <summary>
    /// 打开通用名称输入弹窗（新建/重命名文件夹或方案）。
    /// </summary>
    /// <param name="title">弹窗标题。</param>
    /// <param name="initialValue">初始文本。</param>
    /// <param name="confirmLabel">确认按钮文本。</param>
    /// <param name="onConfirm">确认回调。</param>
    public void ShowTextPrompt(string title, string initialValue, string confirmLabel, Action<string> onConfirm)
    {
        this.textPromptTitle         = title;
        this.textPromptValue         = initialValue;
        this.textPromptConfirmLabel  = confirmLabel;
        this.textPromptOnConfirm     = onConfirm;
        this.textPromptOpen          = true;
        this.openTextPromptNextFrame = true;
    }

    /// <summary>
    /// 打开导入分享码（DP2/DP1）弹窗。
    /// </summary>
    public void ShowImportShareCode()
    {
        this.importShareCode      = string.Empty;
        this.importFolderName     = string.Empty;
        this.importInstallMissing = true;
        this.importPreview        = null;
        this.importError          = null;
        this.importSelectedSources.Clear();
        this.importModalOpen          = true;
        this.openImportModalNextFrame = true;
    }

    /// <summary>
    /// 打开指定文件夹的缺失插件安装弹窗。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <param name="folderName">文件夹名称。</param>
    public void ShowFolderMissingPlugins(Guid folderGUID, string folderName)
    {
        this.missingFolderGUID = folderGUID;
        this.missingFolderName = folderName;
        this.missingPlugins    = this.profiles.GetFolderMissingPlugins(folderGUID);
        this.missingSelectedSources.Clear();
        InitDefaultSelections(this.missingPlugins, this.missingSelectedSources);
        this.missingModalOpen          = true;
        this.openMissingModalNextFrame = true;
    }

    /// <summary>
    /// 打开紧凑的方案管理弹窗。
    /// </summary>
    public void ShowManageProfiles()
    {
        this.manageProfilesOpen          = true;
        this.openManageProfilesNextFrame = true;
    }

    /// <summary>
    /// 绘制所有激活中的弹窗。
    /// </summary>
    public void Draw()
    {
        this.DrawTextPromptModal();
        this.DrawImportShareCodeModal();
        this.DrawFolderMissingModal();
        this.DrawManageProfilesModal();
    }

    private static void InitDefaultSelections(IReadOnlyList<MissingFolderPlugin> items, Dictionary<string, string> selections)
    {
        foreach (var item in items)
        {
            if (item.Candidates.Count > 0)
                selections[item.InternalName] = item.Candidates[0].PluginKey;
        }
    }

    private static void DrawMissingPluginsList
    (
        IReadOnlyList<MissingFolderPlugin> items,
        Dictionary<string, string>         selections,
        float                              width
    )
    {
        var scale  = InstallerTheme.Scale;
        var height = MathF.Min(220f * scale, (items.Count * (InstallerTheme.ControlHeight + (6f * scale))) + (12f * scale));

        using var child = ImRaii.Child("##missing_list"u8, new Vector2(width, height), true);
        if (!child)
            return;

        foreach (var item in items)
        {
            using var id = ImRaii.PushId(item.InternalName);
            ImGui.AlignTextToFramePadding();

            switch (item.Candidates.Count)
            {
                case 0:
                    ImGui.TextColored(InstallerTheme.TextMuted, $"{item.InternalName}（暂无可用来源）");
                    continue;

                case 1:
                {
                    var c = item.Candidates[0];
                    ImGui.TextUnformatted(c.DisplayName);
                    ImGui.SameLine();
                    ImGui.TextColored(InstallerTheme.TextMuted, $"{c.RepoDisplayName} · {c.Version}");
                    continue;
                }
            }

            ImGui.TextUnformatted(item.InternalName);
            ImGui.SameLine();

            if (!selections.TryGetValue(item.InternalName, out var selectedKey))
                selectedKey = item.Candidates[0].PluginKey;

            var current = item.Candidates.FirstOrDefault(c => c.PluginKey == selectedKey) ?? item.Candidates[0];
            ImGui.SetNextItemWidth(MathF.Max(140f * scale, ImGui.GetContentRegionAvail().X));
            using var padding = InstallerWidgets.PushInputStyle();
            using var colors  = InstallerWidgets.PushInputColors();
            using var combo   = ImRaii.Combo("##src", $"{current.RepoDisplayName} · {current.Version}");
            if (!combo)
                continue;

            foreach (var candidate in item.Candidates)
            {
                if (ImGui.Selectable($"{candidate.RepoDisplayName} · {candidate.Version}", candidate.PluginKey == current.PluginKey))
                    selections[item.InternalName] = candidate.PluginKey;
            }
        }
    }

    private void DrawTextPromptModal()
    {
        if (this.textPromptOnConfirm == null)
            return;

        if (this.openTextPromptNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(TEXT_PROMPT_MODAL_ID);
            this.openTextPromptNextFrame = false;
            this.textPromptOpen          = true;
        }

        if (ImGui.BeginPopupModal
                ($"{this.textPromptTitle}{TEXT_PROMPT_MODAL_ID}", ref this.textPromptOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var width = 320f * InstallerTheme.Scale;
            ImGui.SetNextItemWidth(width);

            if (ImGui.IsWindowAppearing())
                ImGui.SetKeyboardFocusHere();

            bool submitted;

            using (InstallerWidgets.PushInputStyle())
            using (InstallerWidgets.PushInputColors())
            {
                submitted = ImGui.InputText("##prompt_input", ref this.textPromptValue, 128, ImGuiInputTextFlags.EnterReturnsTrue);
            }

            var canSubmit = !string.IsNullOrWhiteSpace(this.textPromptValue);
            var confirmed = InstallerWidgets.ModalFooter(this.textPromptConfirmLabel, ButtonKind.Primary, out var cancelled, canSubmit);

            if ((confirmed || (submitted && canSubmit)) && canSubmit)
            {
                var callback = this.textPromptOnConfirm;
                var value    = this.textPromptValue.Trim();
                this.textPromptOnConfirm = null;
                ImGui.CloseCurrentPopup();
                callback(value);
            }
            else if (cancelled)
            {
                this.textPromptOnConfirm = null;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
        else if (!this.textPromptOpen)
        {
            this.textPromptOnConfirm = null;
        }
    }

    private void DrawImportShareCodeModal()
    {
        if (!this.importModalOpen && !this.openImportModalNextFrame)
            return;

        if (this.openImportModalNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(IMPORT_MODAL_TITLE);
            this.openImportModalNextFrame = false;
            this.importModalOpen          = true;
        }

        if (ImGui.BeginPopupModal(IMPORT_MODAL_TITLE, ref this.importModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var scale     = InstallerTheme.Scale;
            var width     = 420f * scale;
            var pasteW    = InstallerWidgets.GetButtonWidth("粘贴");
            var inputW    = MathF.Max(160f * scale, width - pasteW - (6f * scale));
            var codeDirty = false;

            ImGui.SetNextItemWidth(inputW);

            using (InstallerWidgets.PushInputStyle())
            using (InstallerWidgets.PushInputColors())
            {
                if (ImGui.InputTextWithHint("##share_code", "粘贴分享码", ref this.importShareCode, 32768))
                    codeDirty = true;
            }

            ImGui.SameLine(0f, 6f * scale);

            if (InstallerWidgets.Button("##paste_share", "粘贴"))
            {
                this.importShareCode = ImGui.GetClipboardText() ?? string.Empty;
                codeDirty            = true;
            }

            if (codeDirty)
                this.RefreshImportPreview();

            if (!string.IsNullOrEmpty(this.importError))
            {
                ImGuiHelpers.ScaledDummy(4f);
                ImGui.TextColored(InstallerTheme.Error, this.importError);
            }
            else if (this.importPreview is { } preview)
            {
                ImGuiHelpers.ScaledDummy(4f);
                ImGui.SetNextItemWidth(width);
                using (InstallerWidgets.PushInputStyle())
                using (InstallerWidgets.PushInputColors())
                    ImGui.InputTextWithHint("##folder_name", "文件夹名称", ref this.importFolderName, 128);

                ImGuiHelpers.ScaledDummy(4f);
                var summaryText = (preview.InstalledCount, preview.MissingPlugins.Count) switch
                {
                    (_, 0) => $"共{preview.TotalCount}个插件，均已安装。",
                    (0, _) => $"共{preview.TotalCount}个插件，均未安装。",
                    _      => $"共{preview.TotalCount}个插件，已安装{preview.InstalledCount}个，缺失{preview.MissingPlugins.Count}个。"
                };
                ImGui.TextColored(InstallerTheme.TextSecondary, summaryText);

                if (preview.MissingPlugins.Count > 0)
                {
                    ImGuiHelpers.ScaledDummy(4f);
                    DrawMissingPluginsList(preview.MissingPlugins, this.importSelectedSources, width);
                    ImGuiHelpers.ScaledDummy(4f);
                    using (InstallerWidgets.PushInputColors())
                        ImGui.Checkbox("同时安装缺失插件", ref this.importInstallMissing);
                }
            }

            var canImport = this.importPreview != null;

            if (InstallerWidgets.ModalFooter("导入", ButtonKind.Primary, out var cancelled, canImport))
            {
                var result = this.profiles.ConfirmImportShareCode
                (
                    this.importShareCode,
                    this.importFolderName,
                    this.importSelectedSources,
                    this.importInstallMissing
                );

                this.importModalOpen = false;
                ImGui.CloseCurrentPopup();

                if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                    this.showError(result.ErrorMessage);
            }
            else if (cancelled)
            {
                this.importModalOpen = false;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
    }

    private void DrawFolderMissingModal()
    {
        if (!this.missingModalOpen && !this.openMissingModalNextFrame)
            return;

        if (this.openMissingModalNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(MISSING_MODAL_TITLE);
            this.openMissingModalNextFrame = false;
            this.missingModalOpen          = true;
        }

        if (ImGui.BeginPopupModal(MISSING_MODAL_TITLE, ref this.missingModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var width = 420f * InstallerTheme.Scale;

            if (this.missingPlugins.Count > 0)
            {
                ImGui.TextUnformatted($"{this.missingFolderName} · 缺失{this.missingPlugins.Count}个插件");
                ImGuiHelpers.ScaledDummy(4f);
                DrawMissingPluginsList(this.missingPlugins, this.missingSelectedSources, width);
            }
            else
            {
                ImGui.TextColored(InstallerTheme.TextSecondary, "该文件夹没有缺失的插件。");
            }

            var hasInstallable = this.missingPlugins.Any(m => m.Candidates.Count > 0);

            if (InstallerWidgets.ModalFooter("全部安装", ButtonKind.Primary, out var cancelled, hasInstallable))
            {
                var result = this.profiles.InstallFolderMissingPlugins(this.missingFolderGUID, this.missingSelectedSources);
                this.missingModalOpen = false;
                ImGui.CloseCurrentPopup();

                if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                    this.showError(result.ErrorMessage);
            }
            else if (cancelled)
            {
                this.missingModalOpen = false;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
    }

    private void DrawManageProfilesModal()
    {
        if (!this.manageProfilesOpen && !this.openManageProfilesNextFrame)
            return;

        if (this.openManageProfilesNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(MANAGE_PROFILES_MODAL_TITLE);
            this.openManageProfilesNextFrame = false;
            this.manageProfilesOpen          = true;
        }

        var scale = InstallerTheme.Scale;
        ImGui.SetNextWindowSize(new Vector2(440f * scale, 0f), ImGuiCond.Always);

        if (ImGui.BeginPopupModal(MANAGE_PROFILES_MODAL_TITLE, ref this.manageProfilesOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var overview = this.profiles.GetProfileOverview();
            var width    = ImGui.GetContentRegionAvail().X;

            // 方案列表
            foreach (var profile in overview.Profiles)
            {
                using var id = ImRaii.PushId(profile.GUID.ToString("N"));
                this.DrawProfileRow(profile, overview.IsBusy, width);
            }

            ImGuiHelpers.ScaledDummy(6f);
            if (InstallerWidgets.Button("##new_profile", "新建空白方案"))
                this.ShowTextPrompt("新建方案", string.Empty, "创建", name => this.Report(this.profiles.CreateProfile(name, null, true)));

            ImGui.SameLine(0f, 6f * scale);
            if (InstallerWidgets.Button("##copy_profile", "复制当前方案"))
                this.ShowTextPrompt
                    ("复制方案", $"{overview.ActiveProfileName} 副本", "创建", name => this.Report(this.profiles.CreateProfile(name, overview.ActiveProfileGUID, true)));

            // 角色绑定区（有登录角色或已有绑定时展示）
            if (overview.CurrentCharacterContentID != 0 || overview.Bindings.Count > 0)
            {
                ImGuiHelpers.ScaledDummy(8f);
                ImGui.Separator();
                ImGuiHelpers.ScaledDummy(4f);
                ImGui.TextColored(InstallerTheme.TextMuted, "角色自动切换");
                ImGuiHelpers.ScaledDummy(2f);

                if (overview.CurrentCharacterContentID != 0)
                    this.DrawCurrentCharacterBinder(overview, width);

                foreach (var binding in overview.Bindings)
                {
                    if (binding.ContentID == overview.CurrentCharacterContentID)
                        continue;

                    using var bid = ImRaii.PushId($"bind_{binding.ContentID}");
                    this.DrawCharacterBindingRow(binding, overview.Profiles, width);
                }
            }

            ImGuiHelpers.ScaledDummy(8f);
            var closeW = InstallerWidgets.GetButtonWidth("关闭");
            ImGui.SetCursorPosX(ImGui.GetCursorPosX() + MathF.Max(0f, width - closeW));

            if (InstallerWidgets.Button("##close_profiles", "关闭"))
            {
                this.manageProfilesOpen = false;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
    }

    private void DrawProfileRow(ProfileItem profile, bool isBusy, float width)
    {
        var scale   = InstallerTheme.Scale;
        var btnSize = InstallerWidgets.IconButtonSize;
        var rightBtns = profile.IsDefault ?
                            1 :
                            3;
        var actionsW = (btnSize * rightBtns) + ((rightBtns - 1) * 4f * scale);
        var labelW   = MathF.Max(80f * scale, width - actionsW - (8f * scale));

        var display = $"{profile.Name}（{profile.EnabledPluginCount}）";

        using (ImRaii.Disabled(isBusy))
        {
            if (ImGui.Selectable(display, profile.IsActive, ImGuiSelectableFlags.DontClosePopups, new Vector2(labelW, InstallerTheme.ControlHeight)))
                this.Report(this.profiles.SwitchProfile(profile.GUID));
        }

        ImGui.SameLine(0f, 8f * scale);

        if (InstallerWidgets.IconButton("##clone", FontAwesomeIcon.Copy, "复制方案", InstallerTheme.TextMuted))
            this.ShowTextPrompt("复制方案", $"{profile.Name} 副本", "创建", name => this.Report(this.profiles.CreateProfile(name, profile.GUID)));

        if (!profile.IsDefault)
        {
            ImGui.SameLine(0f, 4f * scale);
            if (InstallerWidgets.IconButton("##rename", FontAwesomeIcon.Pen, "重命名", InstallerTheme.TextMuted))
                this.ShowTextPrompt("重命名方案", profile.Name, "保存", name => this.Report(this.profiles.RenameProfile(profile.GUID, name)));

            ImGui.SameLine(0f, 4f * scale);
            if (InstallerWidgets.IconButton("##delete", FontAwesomeIcon.TrashAlt, "删除方案", InstallerTheme.Error, !isBusy))
                this.Report(this.profiles.DeleteProfile(profile.GUID));
        }
    }

    private void DrawCurrentCharacterBinder(ProfileOverview overview, float width)
    {
        var scale = InstallerTheme.Scale;
        var label = FormatCharacterLabel(overview.CurrentCharacterContentID, overview.CurrentCharacterName, overview.CurrentCharacterServerName);

        var bound = overview.Bindings.FirstOrDefault(b => b.ContentID == overview.CurrentCharacterContentID);
        ImGui.AlignTextToFramePadding();
        ImGui.TextUnformatted(label);

        var comboW = 160f * scale;
        ImGui.SameLine(MathF.Max(ImGui.GetCursorPosX() + (8f * scale), width - comboW));
        ImGui.SetNextItemWidth(comboW);
        using var padding = InstallerWidgets.PushInputStyle();
        using var colors  = InstallerWidgets.PushInputColors();
        using var combo   = ImRaii.Combo("##cur_char_bind", bound?.ProfileName ?? "不自动切换");
        if (!combo)
            return;

        if (ImGui.Selectable("不自动切换", bound == null))
            this.Report(this.profiles.UnbindCharacter(overview.CurrentCharacterContentID));

        foreach (var profile in overview.Profiles)
        {
            if (ImGui.Selectable(profile.Name, bound?.ProfileGUID == profile.GUID))
            {
                this.Report
                (
                    this.profiles.BindCharacter
                    (
                        overview.CurrentCharacterContentID,
                        overview.CurrentCharacterName       ?? string.Empty,
                        overview.CurrentCharacterServerName ?? string.Empty,
                        profile.GUID
                    )
                );
            }
        }
    }

    private void DrawCharacterBindingRow(CharacterProfileBindingItem binding, IReadOnlyList<ProfileItem> profileList, float width)
    {
        var scale = InstallerTheme.Scale;
        var label = FormatCharacterLabel(binding.ContentID, binding.DisplayName, binding.ServerName);

        ImGui.AlignTextToFramePadding();
        ImGui.TextColored(InstallerTheme.TextSecondary, label);

        var comboW = 160f * scale;
        ImGui.SameLine(MathF.Max(ImGui.GetCursorPosX() + (8f * scale), width - comboW));
        ImGui.SetNextItemWidth(comboW);
        using var padding = InstallerWidgets.PushInputStyle();
        using var colors  = InstallerWidgets.PushInputColors();
        using var combo   = ImRaii.Combo("##bind", binding.ProfileName);
        if (!combo)
            return;

        if (ImGui.Selectable("不自动切换"))
            this.Report(this.profiles.UnbindCharacter(binding.ContentID));

        foreach (var profile in profileList)
        {
            if (ImGui.Selectable(profile.Name, binding.ProfileGUID == profile.GUID))
                this.Report(this.profiles.BindCharacter(binding.ContentID, binding.DisplayName, binding.ServerName, profile.GUID));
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

    private void RefreshImportPreview()
    {
        this.importPreview = null;
        this.importError   = null;
        this.importSelectedSources.Clear();

        if (string.IsNullOrWhiteSpace(this.importShareCode))
            return;

        var result = this.profiles.PreviewImportShareCode(this.importShareCode);

        if (!result.Success || result.Value == null)
        {
            this.importError = result.ErrorMessage ?? "分享码无效。";
            return;
        }

        this.importPreview    = result.Value;
        this.importFolderName = result.Value.SuggestedFolderName;
        InitDefaultSelections(result.Value.MissingPlugins, this.importSelectedSources);
    }

    private void Report(CommandResult result)
    {
        if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
            this.showError(result.ErrorMessage);
    }

    private void Report<T>(CommandResult<T> result)
    {
        if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
            this.showError(result.ErrorMessage);
    }

    #region 常量

    private const string TEXT_PROMPT_MODAL_ID        = "###InstallerTextPrompt";
    private const string IMPORT_MODAL_TITLE          = "导入分享码###InstallerImportShareCode";
    private const string MISSING_MODAL_TITLE         = "安装缺失插件###InstallerFolderMissingPlugins";
    private const string MANAGE_PROFILES_MODAL_TITLE = "管理方案###InstallerManageProfiles";

    #endregion
}
