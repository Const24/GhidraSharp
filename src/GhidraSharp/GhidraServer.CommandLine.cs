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
    /// taking it (<see cref="ServerCommandLine"/>). Starts nothing and writes nothing. A start asks the same and refuses
    /// with <see cref="InvalidOperationException"/>, where java would otherwise fail in words that name no cause.
    /// </summary>
    /// <param name="options">The options a launch would be given.</param>
    /// <exception cref="InvalidOperationException">No server is found, or the launch is one a start refuses for a path of
    /// the server or of Ghidra, as at a start.</exception>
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
            // Java's own path first: java finds its runtime by it, read as the rest of the line is.
            foreach (var text in args.Prepend(fileName))
            {
                if (!CanWrite(codePage, text))
                {
                    unwritable = text;
                    break;
                }
            }
        }
        // An argfile java reads itself is named by its path.
        return new ServerCommandLine(length, WindowsCommandLineLimit, codePage, unwritable?.TrimStart('@'));
    }

    /// <param name="line">A line that does not fit.</param>
    /// <param name="java">The java the line starts with, which tells java's own path from an argument.</param>
    internal static string CommandLineRefusal(ServerCommandLine line, string java) =>
        line.UnwritableText is not { } text
            ? $"The java command line would be {line.Length} characters, and Windows takes {line.Limit}. The jars of the server and of " +
              "Ghidra are not on it, so what fills it is the JVM options: give fewer or shorter ones, in GhidraServerOptions.JvmArgs or the argfile."
        : text == java
            ? $"java would not start: this machine's ANSI code page ({line.CodePage}) cannot write its path, '{text}', and java on Windows " +
              "finds its own runtime through that code page, so it would exit saying it could not find java.dll. Use a JDK under a folder " +
              "whose name that code page writes, such as plain ASCII: point JAVA_HOME or GhidraServerOptions.JavaExe at it."
            : $"java would not read '{text}' as it is written: it is on java's command line, and this machine's ANSI code page ({line.CodePage}) " +
              "cannot write it, which is how java on Windows reads that line. The jars of the server and of Ghidra are not named there: this " +
              "is a JVM option, from GhidraServerOptions.JvmArgs or the argfile, or the path of an argfile that names no classpath. Change " +
              "the option to text that code page writes, such as plain ASCII; where what it cannot write is the name of a file, the " +
              "argfile's own among them, move that file under a folder whose name the code page writes.";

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
