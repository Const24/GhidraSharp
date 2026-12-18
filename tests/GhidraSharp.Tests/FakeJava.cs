namespace Const24.GhidraSharp.Tests;

/// <summary>
/// Javas on disk that nothing runs: a runtime folder with a <c>bin/java</c> and, when asked, a <c>release</c> file, or a
/// script that stands in for a java that exits before the server listens.
/// </summary>
internal static class FakeJava
{
    public static readonly string FileName = OperatingSystem.IsWindows() ? "java.exe" : "java";

    public static string NewFolder() => Directory.CreateTempSubdirectory("ghs_java_").FullName;

    /// <summary>A runtime at <paramref name="home"/>: its <c>bin/java</c> is the header given, and its release file says what is given.</summary>
    /// <returns>The executable.</returns>
    public static string Runtime(string home, string? version = null, string? osArch = null, ushort? peMachine = null)
    {
        var java = Path.Combine(home, "bin", FileName);
        Directory.CreateDirectory(Path.GetDirectoryName(java)!);
        File.WriteAllBytes(java, peMachine is { } machine ? PeHeader(machine) : []);
        var lines = new[] { version is null ? null : $"JAVA_VERSION=\"{version}\"", osArch is null ? null : $"OS_ARCH=\"{osArch}\"" }.OfType<string>().ToList();
        if (lines.Count > 0)
        {
            File.WriteAllText(Path.Combine(home, "release"), "IMPLEMENTOR=\"Someone\"\n" + string.Join('\n', lines) + "\n");
        }
        return java;
    }

    /// <summary>A launcher by itself in <paramref name="folder"/>, with no runtime around it and so no release file.</summary>
    public static string Launcher(string folder, ushort peMachine)
    {
        Directory.CreateDirectory(folder);
        var java = Path.Combine(folder, FileName);
        File.WriteAllBytes(java, PeHeader(peMachine));
        return java;
    }

    /// <summary>An executable that exits with <paramref name="code"/> at once, whatever it is passed.</summary>
    public static string ExitingWith(int code)
    {
        var folder = NewFolder();
        if (OperatingSystem.IsWindows())
        {
            var script = Path.Combine(folder, "exits.cmd");
            File.WriteAllText(script, $"@exit /b {code}\r\n");
            return script;
        }
        var shell = Path.Combine(folder, "exits");
        File.WriteAllText(shell, $"#!/bin/sh\nexit {code}\n");
        File.SetUnixFileMode(shell, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return shell;
    }

    /// <summary>
    /// An executable that writes the <c>TMP</c> and <c>TEMP</c> it was given into <paramref name="record"/>, as
    /// <c>TMP=...</c> and <c>TEMP=...</c> lines, and exits with <paramref name="code"/>.
    /// </summary>
    public static string RecordingItsTemp(string record, int code)
    {
        var folder = NewFolder();
        if (OperatingSystem.IsWindows())
        {
            var script = Path.Combine(folder, "records.cmd");
            File.WriteAllText(script, $"@echo TMP=%TMP%> \"{record}\"\r\n@echo TEMP=%TEMP%>> \"{record}\"\r\n@exit /b {code}\r\n");
            return script;
        }
        var shell = Path.Combine(folder, "records");
        File.WriteAllText(shell, $"#!/bin/sh\nprintf 'TMP=%s\\nTEMP=%s\\n' \"$TMP\" \"$TEMP\" > '{record}'\nexit {code}\n");
        File.SetUnixFileMode(shell, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return shell;
    }

    /// <summary>
    /// An executable that says the server listens on <paramref name="port"/>, as the JVM does, and waits to be killed, so a
    /// <see cref="GhidraServer"/> started on it talks to whatever a test serves there.
    /// </summary>
    /// <param name="port">The port it names.</param>
    /// <param name="takesTheJar">Whether it first says it took its classpath from the start's jar, as a server does
    /// from the release that start came with; one from before says only that it listens.</param>
    public static string Announcing(int port, bool takesTheJar = true)
    {
        var listening = $"[GhidraSharpServer] listening on 127.0.0.1:{port.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
        string[] lines = takesTheJar ? ["[GhidraSharpServer] classpath from fake.jar: 0 entries", listening] : [listening];
        var folder = NewFolder();
        if (OperatingSystem.IsWindows())
        {
            var script = Path.Combine(folder, "listens.cmd");
            File.WriteAllText(script, string.Concat(lines.Select(line => $"@echo {line}\r\n")) + "@ping -n 600 127.0.0.1 >nul\r\n");
            return script;
        }
        var shell = Path.Combine(folder, "listens");
        File.WriteAllText(shell, "#!/bin/sh\n" + string.Concat(lines.Select(line => $"echo '{line}'\n")) + "exec sleep 600\n");
        File.SetUnixFileMode(shell, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return shell;
    }

    /// <summary>An environment that has only what is given.</summary>
    public static Func<string, string?> Environment(string? javaHome = null, params string[] path) =>
        name => name switch
        {
            "JAVA_HOME" => javaHome,
            "PATH" => path.Length == 0 ? null : string.Join(Path.PathSeparator, path),
            _ => null,
        };

    // A DOS stub whose e_lfanew points just past it, at "PE\0\0" and the machine field: all a reader of the machine needs.
    private static byte[] PeHeader(ushort machine)
    {
        var bytes = new byte[0x40 + 6 + 18];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        bytes[0x3C] = 0x40;
        "PE\0\0"u8.CopyTo(bytes.AsSpan(0x40));
        bytes[0x44] = (byte)machine;
        bytes[0x45] = (byte)(machine >> 8);
        return bytes;
    }
}
