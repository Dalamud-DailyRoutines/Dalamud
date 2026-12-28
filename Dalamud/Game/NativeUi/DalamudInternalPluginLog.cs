using Serilog;
using Serilog.Events;

using Dalamud.Plugin.Services;

namespace Dalamud.Game.NativeUi;

internal sealed class DalamudInternalPluginLog : IPluginLog
{
    public ILogger Logger { get; } = Log.Logger.ForContext("Dalamud.PluginName", "Dalamud.NativeUi");

    public LogEventLevel MinimumLogLevel { get; set; } = LogEventLevel.Debug;

    public void Fatal(string messageTemplate, params object[] values) => this.Logger.Fatal(messageTemplate, values);

    public void Fatal(Exception? exception, string messageTemplate, params object[] values) => this.Logger.Fatal(exception, messageTemplate, values);

    public void Error(string messageTemplate, params object[] values) => this.Logger.Error(messageTemplate, values);

    public void Error(Exception? exception, string messageTemplate, params object[] values) => this.Logger.Error(exception, messageTemplate, values);

    public void Warning(string messageTemplate, params object[] values) => this.Logger.Warning(messageTemplate, values);

    public void Warning(Exception? exception, string messageTemplate, params object[] values) => this.Logger.Warning(exception, messageTemplate, values);

    public void Information(string messageTemplate, params object[] values) => this.Logger.Information(messageTemplate, values);

    public void Information(Exception? exception, string messageTemplate, params object[] values) => this.Logger.Information(exception, messageTemplate, values);

    public void Info(string messageTemplate, params object[] values) => this.Logger.Information(messageTemplate, values);

    public void Info(Exception? exception, string messageTemplate, params object[] values) => this.Logger.Information(exception, messageTemplate, values);

    public void Debug(string messageTemplate, params object[] values) => this.Logger.Debug(messageTemplate, values);

    public void Debug(Exception? exception, string messageTemplate, params object[] values) => this.Logger.Debug(exception, messageTemplate, values);

    public void Verbose(string messageTemplate, params object[] values) => this.Logger.Verbose(messageTemplate, values);

    public void Verbose(Exception? exception, string messageTemplate, params object[] values) => this.Logger.Verbose(exception, messageTemplate, values);

    public void Write(LogEventLevel level, Exception? exception, string messageTemplate, params object[] values) => this.Logger.Write(level, exception, messageTemplate, values);
}
