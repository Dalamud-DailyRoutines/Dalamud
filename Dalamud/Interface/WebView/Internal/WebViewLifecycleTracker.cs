namespace Dalamud.Interface.WebView.Internal;

internal readonly record struct WebViewLifecycleDelta(bool OpenChanged, bool VisibleChanged, bool FocusChanged)
{
    public bool HasAnyChange => this.OpenChanged || this.VisibleChanged || this.FocusChanged;
}

internal struct WebViewLifecycleTracker(bool isOpen, bool isVisible, bool isFocused)
{
    public bool IsOpen { get; private set; } = isOpen;

    public bool IsVisible { get; private set; } = isVisible;

    public bool IsFocused { get; private set; } = isFocused;

    public WebViewLifecycleDelta Update(bool isOpen, bool isVisible, bool isFocused)
    {
        var openChanged    = this.IsOpen    != isOpen;
        var visibleChanged = this.IsVisible != isVisible;
        var focusChanged   = this.IsFocused != isFocused;

        this.IsOpen    = isOpen;
        this.IsVisible = isVisible;
        this.IsFocused = isFocused;

        return new WebViewLifecycleDelta(openChanged, visibleChanged, focusChanged);
    }
}
