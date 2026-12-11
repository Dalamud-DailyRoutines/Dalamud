using System.Collections.Generic;
using System.Threading;
using Dalamud.IoC;
using Dalamud.IoC.Internal;
using Dalamud.Plugin.Services;
using FFXIVClientStructs.FFXIV.Client.UI.Agent;

namespace Dalamud.Game.Agent;

/// <summary>
///     Plugin-scoped version of a AgentLifecycle service.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
[PluginInterface]
[ServiceManager.ScopedService]
#pragma warning disable SA1015
[ResolveVia<IAgentLifecycle>]
#pragma warning restore SA1015
internal class AgentLifecyclePluginScoped : IInternalDisposableService, IAgentLifecycle
{
    [ServiceManager.ServiceDependency]
    private readonly AgentLifecycle agentLifecycleService = Service<AgentLifecycle>.Get();

    private readonly List<AgentLifecycleEventListener> eventListeners = [];
    private readonly Lock                              listenerLock   = new();

    /// <inheritdoc />
    void IInternalDisposableService.DisposeService()
    {
        using var scope = listenerLock.EnterScope();

        foreach (var listener in eventListeners)
            agentLifecycleService.UnregisterListener(listener);

        eventListeners.Clear();
    }

    /// <inheritdoc />
    public void RegisterListener(AgentEvent eventType, IEnumerable<AgentId> agentIds, IAgentLifecycle.AgentEventDelegate handler)
    {
        foreach (var agentId in agentIds)
            RegisterListener(eventType, agentId, handler);
    }

    /// <inheritdoc />
    public void RegisterListener(AgentEvent eventType, AgentId agentId, IAgentLifecycle.AgentEventDelegate handler)
    {
        var listener = new AgentLifecycleEventListener(eventType, agentId, handler);

        using var scope = listenerLock.EnterScope();

        eventListeners.Add(listener);
        agentLifecycleService.RegisterListener(listener);
    }

    /// <inheritdoc />
    public void RegisterListener(AgentEvent eventType, IAgentLifecycle.AgentEventDelegate handler) => RegisterListener
        (eventType, (AgentId)uint.MaxValue, handler);

    /// <inheritdoc />
    public void UnregisterListener(AgentEvent eventType, IEnumerable<AgentId> agentIds, IAgentLifecycle.AgentEventDelegate? handler = null)
    {
        foreach (var agentId in agentIds)
            UnregisterListener(eventType, agentId, handler);
    }

    /// <inheritdoc />
    public void UnregisterListener(AgentEvent eventType, AgentId agentId, IAgentLifecycle.AgentEventDelegate? handler = null)
    {
        using var scope = listenerLock.EnterScope();

        eventListeners.RemoveAll
        (entry =>
            {
                if (entry.EventType != eventType)
                    return false;

                if (entry.AgentId != agentId)
                    return false;

                if (handler is not null && entry.FunctionDelegate != handler)
                    return false;

                agentLifecycleService.UnregisterListener(entry);
                return true;
            }
        );
    }

    /// <inheritdoc />
    public void UnregisterListener(AgentEvent eventType, IAgentLifecycle.AgentEventDelegate? handler = null) => UnregisterListener
        (eventType, (AgentId)uint.MaxValue, handler);

    /// <inheritdoc />
    public void UnregisterListener(params IEnumerable<IAgentLifecycle.AgentEventDelegate> handlers)
    {
        using var scope = listenerLock.EnterScope();

        foreach (var handler in handlers)
        {
            eventListeners.RemoveAll
            (entry =>
                {
                    if (entry.FunctionDelegate != handler)
                        return false;

                    agentLifecycleService.UnregisterListener(entry);
                    return true;
                }
            );
        }
    }

    /// <inheritdoc />
    public unsafe nint GetOriginalVirtualTable(nint virtualTableAddress)
        => (nint)AgentLifecycle.GetOriginalVirtualTable((AgentInterface.AgentInterfaceVirtualTable*)virtualTableAddress);
}
