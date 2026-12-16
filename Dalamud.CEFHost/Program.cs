using System.Runtime.InteropServices;

namespace Dalamud.CEFHost;

internal static partial class Program
{
    private static readonly Lock LogLock = new();

    private static string logFilePath = Path.Combine(AppContext.BaseDirectory, "cefhost.log");

    internal static int RemoteDebuggingPort { get; set; }

    internal static void Log(string message)
    {
        try
        {
            var line = $"[{DateTime.UtcNow:O}] {message}{Environment.NewLine}";
            lock (LogLock)
                File.AppendAllText(logFilePath, line);
        }
        catch (Exception)
        {
            // ignored
        }
    }

    private static Task<int> Main(string[] args)
    {
        string? pipeName           = null;
        string? cachePath          = null;
        string? cefDir             = null;
        var     parentPid          = 0;
        var     requestedDebugPort = 0;

        for (var i = 0; i + 1 < args.Length; i++)
        {
            switch (args[i])
            {
                case "--pipe":
                    pipeName = args[++i];
                    break;
                case "--parent-pid":
                    _ = int.TryParse(args[++i], out parentPid);
                    break;
                case "--cache":
                    cachePath = args[++i];
                    break;
                case "--cef-dir":
                    cefDir = args[++i];
                    break;
                case "--remote-debugging-port":
                    _ = int.TryParse(args[++i], out requestedDebugPort);
                    break;
            }
        }

        if (!string.IsNullOrWhiteSpace(cachePath))
        {
            Directory.CreateDirectory(cachePath);
            lock (LogLock)
                logFilePath = Path.Combine(cachePath, "cefhost.log");
        }

        AppDomain.CurrentDomain.UnhandledException += (_, ev) =>
            Log($"UNHANDLED: {ev.ExceptionObject}");
        TaskScheduler.UnobservedTaskException += (_, ev) =>
            Log($"UNOBSERVED_TASK: {ev.Exception}");

        Log
        (
            $"start pid={Environment.ProcessId} pipe={pipeName} parentPid={parentPid} " +
            $"cache={cachePath} cefDir={cefDir}"
        );
        if (string.IsNullOrWhiteSpace(pipeName))
            return Task.FromResult(2);

        var resolvedCefDir = string.IsNullOrWhiteSpace(cefDir) ?
                                 AppContext.BaseDirectory :
                                 Path.GetFullPath(cefDir);

        if (!File.Exists(Path.Combine(resolvedCefDir, "libcef.dll")))
        {
            Log($"libcef.dll missing in cefDir={resolvedCefDir}");
            return Task.FromResult(3);
        }

        var sameDir = string.Equals
        (
            resolvedCefDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            StringComparison.OrdinalIgnoreCase
        );

        if (!sameDir)
        {
            var currentPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            Environment.SetEnvironmentVariable("PATH", $"{resolvedCefDir}{Path.PathSeparator}{currentPath}");
            if (!SetDllDirectory(resolvedCefDir))
                Log($"SetDllDirectory failed err={Marshal.GetLastWin32Error()} dir={resolvedCefDir}");
        }

        return CEFHostRunner.RunAsync
        (
            pipeName,
            resolvedCefDir,
            sameDir,
            cachePath,
            parentPid,
            requestedDebugPort
        );
    }

    [LibraryImport("kernel32.dll", EntryPoint = "SetDllDirectoryW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDllDirectory(string lpPathName);
}
