using System.Diagnostics;

namespace Const24.GhidraSharp.Tests;

/// <summary>Runs an external tool and hands back its exit code with stdout and stderr together.</summary>
internal static class CommandLine
{
    // withoutVariables: environment variables the tool must not inherit from whoever runs the tests.
    // withVariables: the ones it gets a value of its own for.
    public static async Task<(int ExitCode, string Output)> RunAsync(
        string exe, IEnumerable<string> args, string workingDirectory, IEnumerable<string>? withoutVariables = null,
        IReadOnlyDictionary<string, string>? withVariables = null)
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

        // A build takes the suite's temp home as the rest do, so it must leave no server running that holds files in it (D230).
        psi.Environment["UseSharedCompilation"] = "false";
        psi.Environment["MSBUILDDISABLENODEREUSE"] = "1";
        psi.Environment["DOTNET_CLI_USE_MSBUILD_SERVER"] = "0";
        foreach (var variable in withoutVariables ?? [])
        {
            psi.Environment.Remove(variable);
        }
        foreach (var (variable, value) in withVariables ?? new Dictionary<string, string>())
        {
            psi.Environment[variable] = value;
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
