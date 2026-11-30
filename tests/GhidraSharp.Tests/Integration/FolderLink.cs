using System.Diagnostics;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>A folder reached by a second path: what a process is given is the path through the link.</summary>
internal static class FolderLink
{
    // A junction on Windows, which asks no privilege.
    public static string Create(string link, string target)
    {
        // mklink reads a forward slash as the start of a switch.
        target = Path.GetFullPath(target);
        if (OperatingSystem.IsWindows())
        {
            using var mklink = Process.Start(new ProcessStartInfo("cmd.exe")
            {
                ArgumentList = { "/c", "mklink", "/J", link, target },
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            mklink.WaitForExit();
            Assert.True(mklink.ExitCode == 0 && Directory.Exists(link), $"mklink /J {link} {target}: exit {mklink.ExitCode}");
        }
        else
        {
            Directory.CreateSymbolicLink(link, target);
        }
        return link;
    }

    // By itself and before the folder it is in: a delete that followed the link would empty what it points at.
    public static void Remove(string link)
    {
        if (Directory.Exists(link))
        {
            Directory.Delete(link, recursive: false);
        }
    }
}
