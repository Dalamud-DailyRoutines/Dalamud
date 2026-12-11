using System.Collections.Generic;
using System.Threading;
using Dalamud.IoC;
using Dalamud.IoC.Internal;
using Dalamud.Plugin.Services;
using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.Addon.Lifecycle;

/// <summary>
///     Plugin-scoped version of a AddonLifecycle service.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
[PluginInterface]
[ServiceManager.ScopedService]
#pragma warning disable SA1015
[ResolveVia<IAddonLifecycle>]
#pragma warning restore SA1015
internal class AddonLifecyclePluginScoped : IInternalDisposableService, IAddonLifecycle
{
    [ServiceManager.ServiceDependency]
    private readonly AddonLifecycle addonLifecycleService = Service<AddonLifecycle>.Get();

    private readonly List<AddonLifecycleEventListener> eventListeners = [];
    private readonly Lock                              listenerLock   = new();

    /// <inheritdoc />
    void IInternalDisposableService.DisposeService()
    {
        using var scope = listenerLock.EnterScope();

        foreach (var listener in eventListeners)
            addonLifecycleService.UnregisterListener(listener);

        eventListeners.Clear();
    }

    /// <inheritdoc />
    public void RegisterListener(AddonEvent eventType, IEnumerable<string> addonNames, IAddonLifecycle.AddonEventDelegate handler)
    {
        foreach (var addonName in addonNames)
            RegisterListener(eventType, addonName, handler);
    }

    /// <inheritdoc />
    public void RegisterListener(AddonEvent eventType, string addonName, IAddonLifecycle.AddonEventDelegate handler)
    {
        var listener = new AddonLifecycleEventListener(eventType, addonName, handler);

        using var scope = listenerLock.EnterScope();

        eventListeners.Add(listener);
        addonLifecycleService.RegisterListener(listener);
    }

    /// <inheritdoc />
    public void RegisterListener(AddonEvent eventType, IAddonLifecycle.AddonEventDelegate handler) => RegisterListener(eventType, string.Empty, handler);

    /// <inheritdoc />
    public void UnregisterListener(AddonEvent eventType, IEnumerable<string> addonNames, IAddonLifecycle.AddonEventDelegate? handler = null)
    {
        foreach (var addonName in addonNames)
            UnregisterListener(eventType, addonName, handler);
    }

    /// <inheritdoc />
    public void UnregisterListener(AddonEvent eventType, string addonName, IAddonLifecycle.AddonEventDelegate? handler = null)
    {
        using var scope = listenerLock.EnterScope();

        eventListeners.RemoveAll
        (entry =>
            {
                if (entry.EventType != eventType)
                    return false;

                if (entry.AddonName != addonName)
                    return false;

                if (handler is not null && entry.FunctionDelegate != handler)
                    return false;

                addonLifecycleService.UnregisterListener(entry);
                return true;
            }
        );
    }

    /// <inheritdoc />
    public void UnregisterListener(AddonEvent eventType, IAddonLifecycle.AddonEventDelegate? handler = null) => UnregisterListener
        (eventType, string.Empty, handler);

    /// <inheritdoc />
    public void UnregisterListener(params IEnumerable<IAddonLifecycle.AddonEventDelegate> handlers)
    {
        using var scope = listenerLock.EnterScope();

        foreach (var handler in handlers)
        {
            eventListeners.RemoveAll
            (entry =>
                {
                    if (entry.FunctionDelegate != handler)
                        return false;

                    addonLifecycleService.UnregisterListener(entry);
                    return true;
                }
            );
        }
    }

    /// <inheritdoc />
    public unsafe nint GetOriginalVirtualTable(nint virtualTableAddress)
        => (nint)AddonLifecycle.GetOriginalVirtualTable((AtkUnitBase.AtkUnitBaseVirtualTable*)virtualTableAddress);
}
