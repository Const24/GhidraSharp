using System.Diagnostics;

namespace Const24.GhidraSharp.Tests;

/// <summary>Runs an external tool and hands back its exit code with stdout and stderr together.</summary>
internal static class CommandLine
{
    // withoutVariables: environment variables the tool must not inherit from whoever runs the tests.
    public static async Task<(int ExitCode, string Output)> RunAsync(
        string exe, IEnumerable<string> args, string workingDirectory, IEnumerable<string>? withoutVariables = null)
    {
        var psi = new ProcessStartInfo(exe)
        {
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var variable in withoutVariables ?? [])
        {
            psi.Environment.Remove(variable);
        }

        var ct = TestContext.Current.CancellationToken;
        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        return (process.ExitCode, await stdout + await stderr);
    }

    public static bool IsAvailable(string exe)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo(exe, "--version")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            });
            process?.WaitForExit();
            return process?.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }
}
