// Minimal c_gui implementations so the patched imgui_widgets.cpp links
// without pulling in the whole NeverloseUI shell.
#include "gui.hpp"
#include "imgui.h"
#include "imgui_internal.h"

float c_gui::search_note(const char*) { return 0.f; }
void  c_gui::draw_switch_body(ImDrawList*, const ImRect&, float) {}
bool  c_gui::is_popup_window(const ImGuiWindow*) const { return false; }
void  c_gui::end_animated_popup() {}
bool  c_gui::begin_animated_popup(unsigned int, const char*, int, float) { return false; }
bool  c_gui::popup_fade_visible(unsigned int) const { return false; }
float c_gui::popup_fade_alpha(unsigned int, bool) { return 1.f; }
void  c_gui::popup_surface(ImDrawList*, ImVec2, ImVec2, float, float, bool) {}
void  c_gui::render_circle_for_horizontal_bar(ImVec2, ImColor, float) {}
const char* c_gui::tr(const char* s) const { return s; }