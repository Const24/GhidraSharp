using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Const24.GhidraSharp;

public sealed partial class GhidraServer
{
    // CreateProcess takes 32,767 characters with the terminator among them.
    private const int WindowsCommandLineLimit = 32766;

    private const int Utf8CodePage = 65001;

    /// <summary>
    /// The command line a launch with these options would hand java, and what on this machine would keep java from
    /// taking it (<see cref="ServerCommandLine"/>). Starts nothing. A start asks the same and refuses with
    /// <see cref="InvalidOperationException"/>, where java would otherwise exit saying it cannot find its main class.
    /// </summary>
    /// <param name="options">The options a launch would be given.</param>
    /// <exception cref="InvalidOperationException">No server is found, as at a start.</exception>
    /// <exception cref="IOException">The server or the Ghidra install named does not exist, as at a start.</exception>
    public static ServerCommandLine MeasureCommandLine(GhidraServerOptions? options = null)
    {
        options ??= new GhidraServerOptions();
        var java = FindJava(options, Environment.GetEnvironmentVariable);
        return MeasureCommandLine(java.Path ?? JavaFileName, BuildLaunchArgs(options), OperatingSystem.IsWindows() ? (int?)GetACP() : null);
    }

    /// <param name="fileName">The java a start runs.</param>
    /// <param name="args">What <see cref="BuildLaunchArgs"/> gave.</param>
    /// <param name="ansiCodePage">The code page java reads its command line through, <c>null</c> off Windows.</param>
    internal static ServerCommandLine MeasureCommandLine(string fileName, IReadOnlyList<string> args, int? ansiCodePage)
    {
        var length = CommandLineLength(fileName, args);
        if (ansiCodePage is not { } codePage)
        {
            return new ServerCommandLine(length, null, null, null);
        }
        // A machine set to UTF-8 writes every path, and WideCharToMultiByte takes no "used a default" answer for it.
        string? unwritable = null;
        if (codePage != Utf8CodePage && OperatingSystem.IsWindows())
        {
            foreach (var path in PathsJavaReads(args))
            {
                if (!CanWrite(codePage, path))
                {
                    unwritable = path;
                    break;
                }
            }
        }
        return new ServerCommandLine(length, WindowsCommandLineLimit, codePage, unwritable);
    }

    internal static string CommandLineRefusal(ServerCommandLine line) => line.UnwritablePath is { } path
        ? $"java would not find the server's classes: '{path}' is on its command line, and this machine's ANSI code page " +
          $"({line.CodePage}) cannot write that path, which is how java on Windows reads its classpath. Put the server and Ghidra " +
          "under folders whose names that code page writes, such as plain ASCII."
        : $"The java command line would be {line.Length} characters, and Windows takes {line.Limit}: the classpath names every " +
          "jar of the server and of Ghidra by its whole path. Put Ghidra, or the server, under a shorter path.";

    // The classpath's entries and an argfile: the paths java itself opens, which it reads as ANSI text.
    private static IEnumerable<string> PathsJavaReads(IReadOnlyList<string> args) => args.SelectMany<string, string>((arg, i) =>
        arg.StartsWith('@') ? [arg[1..]]
        : i > 0 && args[i - 1] == "-cp" ? arg.Split(Path.PathSeparator)
        : []);

    // As System.Diagnostics.Process writes it for a ProcessStartInfo.ArgumentList: the file name in quotes, then each
    // argument after a space, quoted where it holds a space or a quote, with the backslashes before a quote doubled.
    internal static int CommandLineLength(string fileName, IReadOnlyList<string> args)
    {
        var name = fileName.Trim();
        var length = name.Length + (name.StartsWith('"') && name.EndsWith('"') ? 0 : 2);
        foreach (var arg in args)
        {
            length += 1 + PastedLength(arg);
        }
        return length;
    }

    private static int PastedLength(string arg)
    {
        if (arg.Length != 0 && !arg.Any(c => char.IsWhiteSpace(c) || c == '"'))
        {
            return arg.Length;
        }
        var length = 2;
        for (var i = 0; i < arg.Length;)
        {
            var backslashes = 0;
            while (i < arg.Length && arg[i] == '\\')
            {
                i++;
                backslashes++;
            }
            if (i == arg.Length)
            {
                length += backslashes * 2;
            }
            else if (arg[i] == '"')
            {
                length += (backslashes * 2) + 2;
                i++;
            }
            else
            {
                length += backslashes + 1;
                i++;
            }
        }
        return length;
    }

    /// <summary>Whether a code page has every character of a text, with no nearest match standing in for one.</summary>
    [SupportedOSPlatform("windows")]
    internal static bool CanWrite(int codePage, string text)
    {
        if (text.Length == 0)
        {
            return true;
        }
        const uint NoBestFit = 0x400;
        var buffer = new byte[Encoding.UTF8.GetMaxByteCount(text.Length)];
        var written = WideCharToMultiByte((uint)codePage, NoBestFit, text, text.Length, buffer, buffer.Length, IntPtr.Zero, out var usedDefault);
        return written > 0 && !usedDefault;
    }

    [DllImport("kernel32.dll")]
    private static extern uint GetACP();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int WideCharToMultiByte(
        uint codePage, uint flags, string text, int textLength, byte[] bytes, int byteCount, IntPtr defaultChar,
        [MarshalAs(UnmanagedType.Bool)] out bool usedDefaultChar);
}
