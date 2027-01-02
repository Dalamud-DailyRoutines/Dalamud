using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal;
using Dalamud.Interface.Utility;
using Dalamud.Utility;

namespace Dalamud.Interface.ImGuiFileDialog;

/// <summary>
///     A file or folder picker.
/// </summary>
public partial class FileDialog
{
    private static Dictionary<string, IconColorItem>? IconMap;

    /// <summary>
    ///     Draws the dialog.
    /// </summary>
    /// <returns>Whether a selection or cancel action was performed.</returns>
    public bool Draw()
    {
        if (!visible) return false;

        var res  = false;
        var name = title + "###" + id;

        bool windowVisible;
        isOk        = false;
        wantsToQuit = false;

        ResetEvents();

        ImGui.SetNextWindowSize(ImGuiHelpers.ScaledVector2(800, 500), ImGuiCond.FirstUseEver);

        if (isModal && !okResultToConfirm)
        {
            ImGui.OpenPopup(name);
            windowVisible = ImGui.BeginPopupModal(name, ref visible, WindowFlags);
        }
        else
            windowVisible = ImGui.Begin(name, ref visible, WindowFlags);

        var wasClosed = false;

        if (!visible)
        {
            // window closed (works whether the window was collapsed or not)
            isOk      = false;
            wasClosed = true;
        }
        else if (windowVisible)
        {
            if (selectedFilter.Empty() && filters.Count > 0)
                selectedFilter = filters[0];

            if (files.Count == 0)
            {
                if (!string.IsNullOrEmpty(defaultFileName))
                {
                    SetDefaultFileName();
                    SetSelectedFilterWithExt(defaultExtension);
                }
                else if (IsDirectoryMode())
                    SetDefaultFileName();

                ScanDir(currentPath);
            }

            DrawHeader();
            DrawContent();
            res = DrawFooter();
        }

        if (windowVisible && isModal && !okResultToConfirm)
            ImGui.EndPopup();

        if (!isModal || okResultToConfirm)
            ImGui.End();

        return wasClosed || ConfirmOrOpenOverWriteFileDialogIfNeeded(res);
    }

    private static float Scaled(float value)
        => value * ImGuiHelpers.GlobalScale;

    private static void AddToIconMap(string[] extensions, FontAwesomeIcon icon, Vector4 color)
    {
        foreach (var ext in extensions)
        {
            IconMap![ext] = new IconColorItem
            {
                Icon  = icon,
                Color = color
            };
        }
    }

    private static IconColorItem GetIcon(string ext)
    {
        if (IconMap == null)
        {
            IconMap = [];
            AddToIconMap(["mp4", "gif", "mov", "avi"],                                                       FontAwesomeIcon.FileVideo,   MiscTextColor);
            AddToIconMap(["pdf"],                                                                            FontAwesomeIcon.FilePdf,     MiscTextColor);
            AddToIconMap(["png", "jpg", "jpeg", "tiff"],                                                     FontAwesomeIcon.FileImage,   ImageTextColor);
            AddToIconMap(["cs", "json", "cpp", "h", "py", "xml", "yaml", "js", "html", "css", "ts", "java"], FontAwesomeIcon.FileCode,    CodeTextColor);
            AddToIconMap(["txt", "md"],                                                                      FontAwesomeIcon.FileAlt,     StandardTextColor);
            AddToIconMap(["zip", "7z", "gz", "tar"],                                                         FontAwesomeIcon.FileArchive, MiscTextColor);
            AddToIconMap(["mp3", "m4a", "ogg", "wav"],                                                       FontAwesomeIcon.FileAudio,   MiscTextColor);
            AddToIconMap(["csv"],                                                                            FontAwesomeIcon.FileCsv,     MiscTextColor);
        }

        return IconMap.TryGetValue(ext.ToLowerInvariant(), out var icon) ?
                   icon :
                   new IconColorItem
                   {
                       Icon  = FontAwesomeIcon.File,
                       Color = StandardTextColor
                   };
    }

    private void DrawHeader()
    {
        DrawPathComposer();

        ImGui.SetCursorPosY(ImGui.GetCursorPosY() + Scaled(2));
        ImGui.Separator();
        ImGui.SetCursorPosY(ImGui.GetCursorPosY() + Scaled(2));

        DrawSearchBar();
    }

    private void DrawPathComposer()
    {
        ImGui.PushFont(InterfaceManager.IconFont);

        if (ImGui.Button
            (
                pathInputActivated ?
                    FontAwesomeIcon.Times.ToIconString() :
                    FontAwesomeIcon.Edit.ToIconString()
            ))
            pathInputActivated = !pathInputActivated;

        ImGui.PopFont();

        ImGui.SameLine();

        if (pathDecomposition.Count > 0)
        {
            if (pathInputActivated)
            {
                ImGui.SetNextItemWidth(ImGui.GetContentRegionAvail().X);
                ImGui.InputText("##pathedit"u8, ref pathInputBuffer, 255);
            }
            else
            {
                for (var idx = 0; idx < pathDecomposition.Count; idx++)
                {
                    if (idx > 0)
                    {
                        ImGui.SameLine();
                        ImGui.SetCursorPosX(ImGui.GetCursorPosX() - Scaled(3));
                    }

                    ImGui.PushID(idx);
                    ImGui.PushStyleColor(ImGuiCol.Button, PathDecompColor);
                    var click = ImGui.Button(pathDecomposition[idx]);
                    ImGui.PopStyleColor();
                    ImGui.PopID();

                    if (click)
                    {
                        currentPath = ComposeNewPath(pathDecomposition.GetRange(0, idx + 1));
                        pathClicked = true;
                        break;
                    }

                    if (ImGui.IsItemClicked(ImGuiMouseButton.Right))
                    {
                        pathInputBuffer    = ComposeNewPath(pathDecomposition.GetRange(0, idx + 1));
                        pathInputActivated = true;
                        break;
                    }
                }
            }
        }
    }

    private void DrawSearchBar()
    {
        ImGui.PushFont(InterfaceManager.IconFont);

        if (ImGui.Button(FontAwesomeIcon.Home.ToIconString()))
            SetPath(".");

        ImGui.PopFont();

        if (ImGui.IsItemHovered())
            ImGui.SetTooltip("重置为当前目录"u8);

        ImGui.SameLine();

        DrawDirectoryCreation();

        if (!createDirectoryMode)
        {
            ImGui.SameLine();
            ImGui.Text("搜索："u8);
            ImGui.SameLine();
            ImGui.SetNextItemWidth(ImGui.GetContentRegionAvail().X);

            if (ImGui.InputText("##InputImGuiFileDialogSearchField"u8, ref searchBuffer, 255))
                ApplyFilteringOnFileList();
        }
    }

    private void DrawDirectoryCreation()
    {
        if (flags.HasFlag(ImGuiFileDialogFlags.DisableCreateDirectoryButton)) return;

        ImGui.PushFont(InterfaceManager.IconFont);

        if (ImGui.Button(FontAwesomeIcon.FolderPlus.ToIconString()) && !createDirectoryMode)
        {
            createDirectoryMode   = true;
            createDirectoryBuffer = string.Empty;
        }

        ImGui.PopFont();

        if (ImGui.IsItemHovered())
            ImGui.SetTooltip("新建文件夹"u8);

        if (createDirectoryMode)
        {
            ImGui.SameLine();
            ImGui.Text("文件夹名称："u8);

            ImGui.SameLine();
            ImGui.SetNextItemWidth(ImGui.GetContentRegionAvail().X - Scaled(100));
            ImGui.InputText("##DirectoryFileName"u8, ref createDirectoryBuffer, 255);

            ImGui.SameLine();

            if (ImGui.Button("确定"u8))
            {
                if (CreateDir(createDirectoryBuffer))
                    SetPath(Path.Combine(currentPath, createDirectoryBuffer));

                createDirectoryMode = false;
            }

            ImGui.SameLine();

            if (ImGui.Button("取消"u8))
                createDirectoryMode = false;
        }
    }

    private void DrawContent()
    {
        var size = ImGui.GetContentRegionAvail() - new Vector2(0, footerHeight);

        if (!flags.HasFlag(ImGuiFileDialogFlags.HideSideBar))
        {
            if (ImGui.BeginChild("##FileDialog_ColumnChild"u8, size))
            {
                ImGui.Columns(2, "##FileDialog_Columns"u8);

                DrawSideBar
                (
                    size with
                    {
                        X = Scaled(150)
                    }
                );

                ImGui.SetColumnWidth(0, Scaled(150));
                ImGui.NextColumn();

                DrawFileListView(size - new Vector2(Scaled(160), 0));

                ImGui.Columns();
            }

            ImGui.EndChild();
        }
        else
            DrawFileListView(size);
    }

    private void DrawSideBar(Vector2 size)
    {
        if (ImGui.BeginChild("##FileDialog_SideBar"u8, size))
        {
            ImGui.SetCursorPosY(ImGui.GetCursorPosY() + Scaled(5));

            var idx = 0;

            foreach (var qa in GetDrives().Concat(quickAccess).Where(qa => !qa.Location.IsNullOrEmpty()))
            {
                ImGui.PushID(idx++);
                ImGui.SetCursorPosX(Scaled(25));

                if (ImGui.Selectable(qa.Text, qa.Text == selectedSideBar) && qa.CheckExistence())
                {
                    SetPath(qa.Location);
                    selectedSideBar = qa.Text;
                }

                ImGui.PushFont(InterfaceManager.IconFont);
                ImGui.SameLine();
                ImGui.SetCursorPosX(0);
                ImGui.Text(qa.Icon.ToIconString());

                ImGui.PopFont();
                ImGui.PopID();
            }
        }

        ImGui.EndChild();
    }

    private unsafe void DrawFileListView(Vector2 size)
    {
        if (!ImGui.BeginChild("##FileDialog_FileList"u8, size))
        {
            ImGui.EndChild();
            return;
        }

        const ImGuiTableFlags TABLE_FLAGS = ImGuiTableFlags.SizingFixedFit |
                                            ImGuiTableFlags.RowBg          |
                                            ImGuiTableFlags.Hideable       |
                                            ImGuiTableFlags.ScrollY        |
                                            ImGuiTableFlags.NoHostExtendX;

        if (ImGui.BeginTable("##FileTable"u8, 4, TABLE_FLAGS, size))
        {
            ImGui.TableSetupScrollFreeze(0, 1);

            var hideType = flags.HasFlag(ImGuiFileDialogFlags.HideColumnType);
            var hideSize = flags.HasFlag(ImGuiFileDialogFlags.HideColumnSize);
            var hideDate = flags.HasFlag(ImGuiFileDialogFlags.HideColumnDate);

            ImGui.TableSetupColumn(" 文件名"u8, ImGuiTableColumnFlags.WidthStretch, -1);
            ImGui.TableSetupColumn
            (
                "类型"u8,
                ImGuiTableColumnFlags.WidthFixed |
                (hideType ?
                     ImGuiTableColumnFlags.DefaultHide :
                     ImGuiTableColumnFlags.None),
                -1,
                1
            );
            ImGui.TableSetupColumn
            (
                "大小"u8,
                ImGuiTableColumnFlags.WidthFixed |
                (hideSize ?
                     ImGuiTableColumnFlags.DefaultHide :
                     ImGuiTableColumnFlags.None),
                -1,
                2
            );
            ImGui.TableSetupColumn
            (
                "修改日期"u8,
                ImGuiTableColumnFlags.WidthFixed |
                (hideDate ?
                     ImGuiTableColumnFlags.DefaultHide :
                     ImGuiTableColumnFlags.None),
                -1,
                3
            );

            ImGui.TableNextRow(ImGuiTableRowFlags.Headers);

            for (var column = 0; column < 4; column++)
            {
                ImGui.TableSetColumnIndex(column);
                var columnName = ImGui.TableGetColumnName(column);
                ImGui.PushID(column);
                ImGui.TableHeader(columnName);
                ImGui.PopID();

                if (ImGui.IsItemClicked())
                {
                    var sorting = GetNewSorting(column);
                    SortFields(sorting);
                }
            }

            if (filteredFiles.Count > 0)
            {
                using var scope = filesLock.EnterScope();

                var clipper = ImGui.ImGuiListClipper();

                clipper.Begin(filteredFiles.Count);

                while (clipper.Step())
                {
                    for (var i = clipper.DisplayStart; i < clipper.DisplayEnd; i++)
                    {
                        if (i < 0) continue;

                        var file        = filteredFiles[i];
                        var selected    = selectedFileNames.Contains(file.FileName);
                        var needToBreak = false;

                        var dir = file.Type == FileStructType.Directory;
                        var item = !dir ?
                                       GetIcon(file.Ext) :
                                       new IconColorItem
                                       {
                                           Color = DirTextColor,
                                           Icon  = FontAwesomeIcon.Folder
                                       };

                        ImGui.PushStyleColor
                        (
                            ImGuiCol.Text,
                            selected ?
                                SelectedTextColor :
                                item.Color
                        );

                        ImGui.TableNextRow();

                        if (ImGui.TableNextColumn())
                            needToBreak = SelectableItem(file, selected, item.Icon);

                        if (ImGui.TableNextColumn())
                            ImGui.Text(file.Ext);

                        if (ImGui.TableNextColumn())
                        {
                            if (file.Type == FileStructType.File)
                                ImGui.Text(file.FormattedFileSize + " ");
                            else
                                ImGui.Text(" "u8);
                        }

                        if (ImGui.TableNextColumn())
                        {
                            var sz = ImGui.CalcTextSize(file.FileModifiedDate);
                            ImGui.SetNextItemWidth(sz.X      + Scaled(5));
                            ImGui.Text(file.FileModifiedDate + " ");
                        }

                        ImGui.PopStyleColor();

                        if (needToBreak) break;
                    }
                }

                clipper.End();
                clipper.Destroy();
            }

            if (pathInputActivated)
            {
                if (ImGui.IsKeyReleased(ImGuiKey.Enter))
                {
                    if (Directory.Exists(pathInputBuffer)) SetPath(pathInputBuffer);
                    pathInputActivated = false;
                }

                if (ImGui.IsKeyReleased(ImGuiKey.Escape))
                    pathInputActivated = false;
            }

            ImGui.EndTable();
        }

        if (pathClicked)
            SetPath(currentPath);

        ImGui.EndChild();
    }

    private bool SelectableItem(FileStruct file, bool selected, FontAwesomeIcon icon)
    {
        const ImGuiSelectableFlags FLAGS = ImGuiSelectableFlags.AllowDoubleClick | ImGuiSelectableFlags.SpanAllColumns;

        ImGui.PushFont(InterfaceManager.IconFont);

        ImGui.Text(icon.ToIconString());
        ImGui.PopFont();

        ImGui.SameLine(Scaled(25f));

        if (ImGui.Selectable(file.FileName, selected, FLAGS))
        {
            if (file.Type == FileStructType.Directory)
            {
                if (ImGui.IsMouseDoubleClicked(ImGuiMouseButton.Left))
                {
                    pathClicked = SelectDirectory(file);
                    return true;
                }

                if (IsDirectoryMode())
                    SelectFileName(file);
            }
            else
            {
                SelectFileName(file);

                if (ImGui.IsMouseDoubleClicked(ImGuiMouseButton.Left))
                {
                    wantsToQuit = true;
                    isOk        = true;
                }
            }
        }

        return false;
    }

    private bool SelectDirectory(FileStruct file)
    {
        var pathClick = false;

        if (file.FileName == "..")
        {
            if (pathDecomposition.Count > 1)
            {
                currentPath = ComposeNewPath(pathDecomposition.GetRange(0, pathDecomposition.Count - 1));
                pathClick   = true;
            }
        }
        else
        {
            var newPath = Path.Combine(currentPath, file.FileName);

            if (Directory.Exists(newPath))
                currentPath = newPath;

            pathClick = true;
        }

        return pathClick;
    }

    private void SelectFileName(FileStruct file)
    {
        if (ImGui.GetIO().KeyCtrl)
        {
            if (selectionCountMax == 0)
            {
                // infinite select
                if (!selectedFileNames.Contains(file.FileName))
                    AddFileNameInSelection(file.FileName, true);
                else
                    RemoveFileNameInSelection(file.FileName);
            }
            else
            {
                if (selectedFileNames.Count < selectionCountMax)
                {
                    if (!selectedFileNames.Contains(file.FileName))
                        AddFileNameInSelection(file.FileName, true);
                    else
                        RemoveFileNameInSelection(file.FileName);
                }
            }
        }
        else if (ImGui.GetIO().KeyShift)
        {
            if (selectionCountMax != 1)
            {
                // can select a block
                selectedFileNames.Clear();

                var startMultiSelection       = false;
                var fileNameToSelect          = file.FileName;
                var savedLastSelectedFileName = string.Empty;

                foreach (var f in filteredFiles)
                {
                    // select top-to-bottom
                    if (f.FileName == lastSelectedFileName)
                    {
                        // start (the previously selected one)
                        startMultiSelection = true;
                        AddFileNameInSelection(lastSelectedFileName, false);
                    }
                    else if (startMultiSelection)
                    {
                        if (selectionCountMax == 0 || selectedFileNames.Count < selectionCountMax)
                            AddFileNameInSelection(f.FileName, false);
                        else
                        {
                            if (!string.IsNullOrEmpty(savedLastSelectedFileName))
                                lastSelectedFileName = savedLastSelectedFileName;

                            break;
                        }
                    }

                    // select bottom-to-top
                    if (f.FileName == fileNameToSelect)
                    {
                        if (!startMultiSelection)
                        {
                            savedLastSelectedFileName = lastSelectedFileName;
                            lastSelectedFileName      = fileNameToSelect;
                            fileNameToSelect          = savedLastSelectedFileName;
                            startMultiSelection       = true;
                            AddFileNameInSelection(lastSelectedFileName, false);
                        }
                        else
                        {
                            if (!string.IsNullOrEmpty(savedLastSelectedFileName))
                                lastSelectedFileName = savedLastSelectedFileName;

                            break;
                        }
                    }
                }
            }
        }
        else
        {
            selectedFileNames.Clear();
            fileNameBuffer = string.Empty;
            AddFileNameInSelection(file.FileName, true);
        }
    }

    private void AddFileNameInSelection(string name, bool setLastSelection)
    {
        selectedFileNames.Add(name);

        fileNameBuffer = selectedFileNames.Count == 1 ?
                             name :
                             $"已选择{selectedFileNames.Count}个文件";

        SelectionChanged(this, GetFilePathName());

        if (setLastSelection)
            lastSelectedFileName = name;
    }

    private void RemoveFileNameInSelection(string name)
    {
        selectedFileNames.Remove(name);

        fileNameBuffer = selectedFileNames.Count == 1 ?
                             name :
                             $"已选择{selectedFileNames.Count}个文件";
    }

    private bool DrawFooter()
    {
        var posY = ImGui.GetCursorPosY();

        ImGui.Text
        (
            IsDirectoryMode() ?
                "文件夹路径："u8 :
                "文件名："u8
        );

        ImGui.SameLine();

        var width = ImGui.GetContentRegionAvail().X - Scaled(100);

        if (filters.Count > 0)
            width -= Scaled(150);

        var selectOnly = flags.HasFlag(ImGuiFileDialogFlags.SelectOnly);

        ImGui.SetNextItemWidth(width);
        if (selectOnly) ImGui.PushStyleVar(ImGuiStyleVar.Alpha, 0.5f);
        ImGui.InputText
        (
            "##FileName"u8,
            ref fileNameBuffer,
            255,
            selectOnly ?
                ImGuiInputTextFlags.ReadOnly :
                ImGuiInputTextFlags.None
        );
        if (selectOnly) ImGui.PopStyleVar();

        if (filters.Count > 0)
        {
            ImGui.SameLine();
            var needToApplyNewFilter = false;

            ImGui.SetNextItemWidth(Scaled(150f));

            if (ImGui.BeginCombo("##Filters"u8, selectedFilter.Filter))
            {
                var idx = 0;

                foreach (var filter in filters)
                {
                    var selected = filter.Filter == selectedFilter.Filter;
                    ImGui.PushID(idx++);

                    if (ImGui.Selectable(filter.Filter, selected))
                    {
                        selectedFilter       = filter;
                        needToApplyNewFilter = true;
                    }

                    ImGui.PopID();
                }

                ImGui.EndCombo();
            }

            if (needToApplyNewFilter)
                SetPath(currentPath);
        }

        var res = false;

        ImGui.SameLine();

        var disableOk = string.IsNullOrEmpty(fileNameBuffer) || (selectOnly && !IsItemSelected());
        if (disableOk) ImGui.PushStyleVar(ImGuiStyleVar.Alpha, 0.5f);

        if (ImGui.Button("确定"u8) && !disableOk)
        {
            isOk = true;
            res  = true;
        }

        if (disableOk) ImGui.PopStyleVar();

        ImGui.SameLine();

        if (ImGui.Button("取消"u8))
        {
            isOk = false;
            res  = true;
        }

        footerHeight = ImGui.GetCursorPosY() - posY;

        if (wantsToQuit && isOk)
            res = true;

        return res;
    }

    private bool IsItemSelected() => selectedFileNames.Count > 0 || IsDirectoryMode();

    private bool ConfirmOrOpenOverWriteFileDialogIfNeeded(bool lastAction)
    {
        if (IsDirectoryMode()) return lastAction;
        if (!isOk && lastAction) return true; // no need to confirm anything, since it was cancelled

        var confirmOverwrite = flags.HasFlag(ImGuiFileDialogFlags.ConfirmOverwrite);

        if (isOk && lastAction && !confirmOverwrite) return true;

        if (okResultToConfirm || (isOk && lastAction && confirmOverwrite))
        {
            // if waiting on a confirmation, or need to start one
            if (isOk)
            {
                if (!File.Exists(GetFilePathName()))
                {
                    // quit dialog, it doesn't exist anyway
                    return true;
                }

                // already exists, open dialog to confirm overwrite
                isOk              = false;
                okResultToConfirm = true;
            }

            var name = $"文件已存在##{title}{id}OverWriteDialog";
            var res  = false;
            var open = true;

            ImGui.OpenPopup(name);

            if (ImGui.BeginPopupModal(name, ref open, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoResize | ImGuiWindowFlags.NoMove))
            {
                ImGui.Text("是否覆盖现有文件？"u8);

                if (ImGui.Button("覆盖"u8))
                {
                    okResultToConfirm = false;
                    isOk              = true;
                    res               = true;
                    ImGui.CloseCurrentPopup();
                }

                ImGui.SameLine();

                if (ImGui.Button("取消"u8))
                {
                    okResultToConfirm = false;
                    isOk              = false;
                    res               = false;
                    ImGui.CloseCurrentPopup();
                }

                ImGui.EndPopup();
            }

            return res;
        }

        return false;
    }

    #region 常量

    private static Vector4 PathDecompColor   = new(0.188f, 0.188f, 0.2f, 1f);
    private static Vector4 SelectedTextColor = new(1.00000000000f, 0.33333333333f, 0.33333333333f, 1f);
    private static Vector4 DirTextColor      = new(0.54509803922f, 0.91372549020f, 0.99215686275f, 1f);
    private static Vector4 CodeTextColor     = new(0.94509803922f, 0.98039215686f, 0.54901960784f, 1f);
    private static Vector4 MiscTextColor     = new(1.00000000000f, 0.47450980392f, 0.77647058824f, 1f);
    private static Vector4 ImageTextColor    = new(0.31372549020f, 0.98039215686f, 0.48235294118f, 1f);
    private static Vector4 StandardTextColor = new(1f);

    #endregion
}
