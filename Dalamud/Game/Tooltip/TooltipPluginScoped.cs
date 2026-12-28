using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Tooltip.Classes;
using Dalamud.IoC;
using Dalamud.IoC.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Services;

namespace Dalamud.Game.Tooltip;

[PluginInterface]
[ServiceManager.ScopedService]
#pragma warning disable SA1015
[ResolveVia<ITooltip>]
#pragma warning restore SA1015
internal sealed class TooltipPluginScoped : IInternalDisposableService, ITooltip
{
    [ServiceManager.ServiceDependency]
    private readonly Tooltip tooltipService = Service<Tooltip>.Get();

    [ServiceManager.ServiceDependency]
    private readonly DalamudConfiguration configuration = Service<DalamudConfiguration>.Get();

    private readonly string                     sourceName;
    private readonly string                     sourceInternalName;
    private readonly List<TooltipEventListener> listeners    = [];
    private readonly Lock                       listenerLock = new();

    internal TooltipPluginScoped(LocalPlugin? localPlugin)
    {
        this.sourceName         = localPlugin?.Name         ?? INTERNAL_SOURCE_NAME;
        this.sourceInternalName = localPlugin?.InternalName ?? INTERNAL_SOURCE_NAME;
    }

    public bool UserHidden
    {
        get => this.configuration.TooltipIgnore.Contains(this.sourceInternalName);
        set
        {
            if (value == this.UserHidden)
                return;

            var others = this.configuration.TooltipIgnore.Where(name => name != this.sourceInternalName);
            this.configuration.TooltipIgnore = value ?
                                                   [.. others, this.sourceInternalName] :
                                                   [.. others];
            this.configuration.QueueSave();
        }
    }

    public void DisposeService() =>
        this.RemoveListeners(_ => true);

    public void RegisterListener(TooltipType type, ITooltip.TooltipChanged tooltipChangedDelegate)
    {
        using var scope = this.listenerLock.EnterScope();

        var newListener = new TooltipEventListener
        {
            SourcePluginName   = this.sourceName,
            SourceInternalName = this.sourceInternalName,
            ListenerDelegate   = tooltipChangedDelegate,
            TooltipType        = type
        };

        this.listeners.Add(newListener);
        this.tooltipService.RegisterListener(newListener);
    }

    public void UnregisterListener(TooltipType type, ITooltip.TooltipChanged tooltipChangedDelegate) =>
        this.RemoveListeners(listener => listener.TooltipType == type && listener.ListenerDelegate == tooltipChangedDelegate);

    public void UnregisterListener(TooltipType type) =>
        this.RemoveListeners(listener => listener.TooltipType == type);

    public void UnregisterListener(ITooltip.TooltipChanged tooltipChangedDelegate) =>
        this.RemoveListeners(listener => listener.ListenerDelegate == tooltipChangedDelegate);

    public void UnregisterListener(params ITooltip.TooltipChanged[] delegates)
    {
        foreach (var listener in delegates)
            this.UnregisterListener(listener);
    }

    private void RemoveListeners(Predicate<TooltipEventListener> match)
    {
        using var scope = this.listenerLock.EnterScope();

        foreach (var listener in this.listeners.FindAll(match))
        {
            this.tooltipService.UnregisterListener(listener);
            this.listeners.Remove(listener);
        }
    }

    #region 常量

    internal const string INTERNAL_SOURCE_NAME = "Dalamud";

    #endregion
}
