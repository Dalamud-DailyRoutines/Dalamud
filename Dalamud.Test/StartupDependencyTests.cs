using System;
using System.Collections.Generic;
using System.Reflection;

using Dalamud.Game;
using Dalamud.Interface.Internal;
using Dalamud.Interface.WebView.Internal;
using Dalamud.IoC.Internal;

using Xunit;

namespace Dalamud.Test;

public class StartupDependencyTests
{
    [Theory]
    [InlineData(typeof(FrameworkPluginScoped))]
    [InlineData(typeof(WebViewProviderPluginScoped))]
    public void SynchronousPluginServicesDoNotRequireFirstFrame(Type service)
    {
        var dependencies = GetStartupDependencies(service);
        Assert.DoesNotContain(typeof(InterfaceManager.InterfaceManagerWithScene), dependencies);
    }

    [Fact]
    public void WebViewInputWaitsForBothTheManagerAndTheSceneBoundIme()
    {
        var dependencies = GetStartupDependencies(typeof(WebViewInput));
        Assert.Contains(typeof(WebViewManager), dependencies);
        Assert.Contains(typeof(DalamudIme), dependencies);
        Assert.Contains(typeof(InterfaceManager.InterfaceManagerWithScene), dependencies);
    }

    // Inspect metadata without starting the global service container or installing game hooks.
    private static HashSet<Type> GetStartupDependencies(Type service)
    {
        const BindingFlags Flags = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        var visited = new HashSet<Type>();

        void Visit(Type type)
        {
            if (!visited.Add(type) || type.IsDefined(typeof(ServiceManager.ProvidedServiceAttribute)))
                return;

            // Plugin-scoped services use IoC constructors, which need not be marked ServiceConstructor.
            var scoped = type.IsDefined(typeof(ServiceManager.ScopedServiceAttribute));
            foreach (var ctor in type.GetConstructors(Flags))
            {
                if (!scoped && !ctor.IsDefined(typeof(ServiceManager.ServiceConstructor)))
                    continue;

                foreach (var parameter in ctor.GetParameters())
                {
                    if (parameter.ParameterType.IsDefined(typeof(ServiceManager.ServiceAttribute)))
                        Visit(parameter.ParameterType);
                }
            }

            foreach (var field in type.GetFields(Flags))
            {
                if (field.IsDefined(typeof(ServiceManager.ServiceDependency)))
                    Visit(field.FieldType);
            }

            foreach (var dependency in type.GetCustomAttributes<InherentDependencyAttribute>())
                Visit(dependency.GetType().GetGenericArguments()[0]);
        }

        Visit(service);
        return visited;
    }
}
