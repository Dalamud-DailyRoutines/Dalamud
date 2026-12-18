using System;
using System.Text.Json.Serialization;

namespace Dalamud.Interface.WebView.Protocol;

internal static class WebViewIPC
{
    public const int PROTOCOL_VERSION = 4;

    [JsonPolymorphic(TypeDiscriminatorPropertyName = "op")]
    [JsonDerivedType(typeof(CreateSurfaceCommand),       "create")]
    [JsonDerivedType(typeof(RegisterVirtualHostCommand), "virtualHost")]
    [JsonDerivedType(typeof(NavigateCommand),            "navigate")]
    [JsonDerivedType(typeof(NavigateHtmlCommand),        "navigateHtml")]
    [JsonDerivedType(typeof(ResizeCommand),              "resize")]
    [JsonDerivedType(typeof(SetActiveCommand),           "setActive")]
    [JsonDerivedType(typeof(SetFrameRateCommand),        "setFrameRate")]
    [JsonDerivedType(typeof(SetAudioMutedCommand),       "setAudioMuted")]
    [JsonDerivedType(typeof(OpenDevToolsCommand),        "openDevTools")]
    [JsonDerivedType(typeof(CloseDevToolsCommand),       "closeDevTools")]
    [JsonDerivedType(typeof(ReleaseStreamCommand),       "releaseStream")]
    [JsonDerivedType(typeof(ResourceResponseCommand),    "resourceRes")]
    [JsonDerivedType(typeof(PostMessageCommand),         "postMessage")]
    [JsonDerivedType(typeof(MouseMoveCommand),           "mouseMove")]
    [JsonDerivedType(typeof(MouseButtonCommand),         "mouseButton")]
    [JsonDerivedType(typeof(MouseWheelCommand),          "mouseWheel")]
    [JsonDerivedType(typeof(KeyEventCommand),            "keyEvent")]
    [JsonDerivedType(typeof(IMECompositionCommand),      "imeComposition")]
    [JsonDerivedType(typeof(IMECommitCommand),           "imeCommit")]
    [JsonDerivedType(typeof(IMECancelCommand),           "imeCancel")]
    [JsonDerivedType(typeof(DisposeSurfaceCommand),      "dispose")]
    public abstract record HostCommand;

    public sealed record CreateSurfaceCommand
    (
        string  Id,
        int     Width,
        int     Height,
        uint    BackgroundColorRgba,
        int     FrameRate,
        string? InitScript
    ) : HostCommand;

    public sealed record RegisterVirtualHostCommand
    (
        string Id,
        string Host,
        string Folder
    ) : HostCommand;

    public sealed record NavigateCommand
    (
        string Id,
        string Url
    ) : HostCommand;

    public sealed record NavigateHtmlCommand
    (
        string Id,
        string Html
    ) : HostCommand;

    public sealed record ResizeCommand
    (
        string Id,
        int    Width,
        int    Height
    ) : HostCommand;

    public sealed record SetActiveCommand
    (
        string Id,
        bool   Active
    ) : HostCommand;

    public sealed record SetAudioMutedCommand
    (
        string Id,
        bool   Muted
    ) : HostCommand;

    public sealed record SetFrameRateCommand
    (
        int FrameRate
    ) : HostCommand;

    public sealed record OpenDevToolsCommand
    (
        string Id
    ) : HostCommand;

    public sealed record CloseDevToolsCommand
    (
        string Id
    ) : HostCommand;

    public sealed record ReleaseStreamCommand
    (
        string Key
    ) : HostCommand;

    public sealed record ResourceResponseCommand
    (
        long    RequestId,
        bool    Found,
        int     StatusCode,
        string  ContentType,
        string? BodyBase64,
        string? CacheControl
    ) : HostCommand;

    public sealed record PostMessageCommand
    (
        string Id,
        string Json
    ) : HostCommand;

    public sealed record MouseMoveCommand
    (
        string Id,
        int    X,
        int    Y,
        int    Buttons,
        int    Modifiers
    ) : HostCommand;

    public sealed record MouseButtonCommand
    (
        string Id,
        int    Button,
        bool   IsDown,
        int    X,
        int    Y,
        int    Buttons,
        int    Modifiers,
        int    ClickCount
    ) : HostCommand;

    public sealed record MouseWheelCommand
    (
        string Id,
        int    X,
        int    Y,
        int    DeltaX,
        int    DeltaY,
        int    Modifiers
    ) : HostCommand;

    public sealed record KeyEventCommand
    (
        string Id,
        string Kind,
        int    VirtualKey,
        int    NativeKey,
        int    Modifiers,
        bool   IsSystemKey
    ) : HostCommand;

    public sealed record IMECompositionCommand
    (
        string Id,
        string Text
    ) : HostCommand;

    public sealed record IMECommitCommand
    (
        string Id,
        string Text
    ) : HostCommand;

    public sealed record IMECancelCommand
    (
        string Id
    ) : HostCommand;

    public sealed record DisposeSurfaceCommand
    (
        string Id
    ) : HostCommand;

    [JsonPolymorphic(TypeDiscriminatorPropertyName = "op")]
    [JsonDerivedType(typeof(HelloEvent),           "hello")]
    [JsonDerivedType(typeof(ResourceRequestEvent), "resourceReq")]
    [JsonDerivedType(typeof(SurfaceReadyEvent),    "ready")]
    [JsonDerivedType(typeof(FramePresentedEvent),  "frame")]
    [JsonDerivedType(typeof(WebMessageEvent),      "webMessage")]
    [JsonDerivedType(typeof(IMECaretRectEvent),    "imeRect")]
    [JsonDerivedType(typeof(IMEFocusEvent),        "imeFocus")]
    public abstract record HostEvent;

    public sealed record HelloEvent
    (
        int ProtocolVersion
    ) : HostEvent;

    public sealed record ResourceRequestEvent
    (
        long   RequestId,
        string SurfaceId,
        string Path,
        string Query,
        string Method
    ) : HostEvent;

    public sealed record SurfaceReadyEvent
    (
        string Id
    ) : HostEvent;

    public sealed record FramePresentedEvent
    (
        string Id,
        long   Handle0,
        long   Handle1,
        int    AllocWidth,
        int    AllocHeight,
        int    Slot,
        int    Width,
        int    Height,
        double CopyMs,
        bool   Accelerated,
        Guid?  PixelBufferId = null,
        long   PixelStamp = 0,
        int    PixelCapacity = 0
    ) : HostEvent;

    public sealed record WebMessageEvent
    (
        string Id,
        string Json
    ) : HostEvent;

    public sealed record IMECaretRectEvent
    (
        string Id,
        int    X,
        int    Y
    ) : HostEvent;

    public sealed record IMEFocusEvent
    (
        string Id,
        bool   Editable,
        int    X,
        int    Y
    ) : HostEvent;
}
