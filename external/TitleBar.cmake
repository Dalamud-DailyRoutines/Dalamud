# gc-imgui submits collapse before close. Both rectangles include frame padding,
# and IsMouseHoveringRect adds touch padding again. Keep the shared boundary
# halfway between the icons without moving either drawing or editing the submodule.
set(widgets "${IMGUI_DIR}/imgui_widgets.cpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${widgets}")
file(READ "${widgets}" source)
set(original [=[
    ImRect bb(pos, pos + ImVec2(g.FontSize, g.FontSize) + g.Style.FramePadding * 2.0f);
    ItemAdd(bb, id);
    bool hovered, held;
    bool pressed = ButtonBehavior(bb, id, &hovered, &held, ImGuiButtonFlags_None);

]=])
set(replacement [=[
    ImRect bb(pos, pos + ImVec2(g.FontSize, g.FontSize) + g.Style.FramePadding * 2.0f);
    // Keep the original item rectangle for navigation and drawing.
    ImRect hit = bb;
    if (!dock_node && window->HasCloseButton && g.Style.WindowMenuButtonPosition == ImGuiDir_Right)
        hit.Max.x -= g.Style.FramePadding.x + g.Style.TouchExtraPadding.x;
    ItemAdd(bb, id);
    bool hovered, held;
    bool pressed = ButtonBehavior(hit, id, &hovered, &held, ImGuiButtonFlags_None);

]=])
string(REPLACE "${original}" "${replacement}" patched "${source}")
if(patched STREQUAL source)
    message(FATAL_ERROR "Review the CollapseButton hit area fix after updating gc-imgui")
endif()
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/imgui_widgets.cpp" CONTENT "${patched}" @ONLY)
