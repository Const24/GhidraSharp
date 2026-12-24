using System.ComponentModel;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What a start settles before java runs, beyond its command line: the launch folder, where the jar that carries the
/// classpath is kept, the folder of the JVM's own there that java runs in, and the paths Ghidra cannot work from. The fake
/// java exits with 3, so a start that says so ran it, and one that says anything else refused first.
/// </summary>
public sealed class ServerLaunchTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // A temp folder is whatever TMP names, a shared one on some machines, and a jar found in the launch folder is taken
    // as the classpath: so the default is under the user's own data on every system. Named here by itself, since the
    // suite points the default at its own home (D253).
    [Fact]
    public void With_no_folder_named_java_runs_under_the_users_local_application_data_and_not_under_the_temp_folder()
    {
        var own = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
        Assert.NotEqual("", own);

        var folder = LaunchJar.UserFolder();

        Assert.Equal(Path.Combine(own, "ghidrasharp-launch"), folder);
        Assert.False(folder!.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase), folder);
    }

    // A user can have no such folder, off Windows where there is no home to put it under. The temp folder is no
    // stand-in, for the reason above: the start asks for a folder by its option.
    [Fact]
    public void A_user_with_no_local_application_data_is_asked_to_name_a_folder_and_none_is_made_for_the_start()
    {
        var options = new GhidraServerOptions();

        var prepared = GhidraServer.PrepareLaunchFolder(LaunchJar.For([Path.GetFullPath("server.jar")]), options, userFolder: null, out var own);

        Assert.Null(own);
        Assert.Equal(new ServerLaunchFolder(null, "this user has no local application data folder to keep it under"), prepared);
        var refusal = GhidraServer.LaunchFolderRefusal(prepared, options);
        Assert.StartsWith(
            "A start keeps the jar that carries the classpath in a folder of its own, and runs java in a folder of the JVM's own there: " +
            "ghidrasharp-launch under the " +
            "user's local application data. It cannot: this user has no local application data folder to keep it under. Name a folder " +
            "this user can write", refusal, StringComparison.Ordinal);
        Assert.EndsWith("in GhidraServerOptions.LaunchDirectory.", refusal, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_start_keeps_its_jar_in_the_folder_the_options_name_and_runs_java_there()
    {
        using var scene = new Scene();
        // Relative, as a caller may give it: read against the folder this process runs in.
        var named = Path.GetRelativePath(Environment.CurrentDirectory, Path.Combine(scene.Root, "launch"));
        var options = scene.Options(launchDirectory: named);

        var prepared = GhidraServer.PrepareLaunchFolder(options);
        var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

        Assert.Equal(new ServerLaunchFolder(Path.Combine(scene.Root, "launch"), null), prepared);
        Assert.True(File.Exists(Path.Combine(scene.Root, "launch", GhidraServer.PlanLaunch(options).Jar!.FileName)));
        Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
    }

    // Java on Windows reads its temp folder whole from a TMP of up to 259 characters, and a JVM's is 25 longer than the launch
    // folder: from 235 to 258 a start ran java all the same, with the temp folder of the process that started it, whose cache
    // files Ghidra's load deletes, and said nothing (B71). The numbers are written out, as the public texts give them.
    [Fact]
    public async Task A_launch_folder_too_long_for_the_JVM_s_temp_folder_is_refused_by_name_and_the_longest_it_takes_runs_java()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "java reads its temp folder from TMP on Windows alone");
        using var scene = new Scene();
        var record = Path.Combine(scene.Root, "longest.txt");
        var longest = scene.Options(launchDirectory: scene.FolderOfLength(234, "launch"), java: FakeJava.RecordingItsLaunch(record, 3));
        var tooLong = scene.Options(launchDirectory: scene.FolderOfLength(235, "launch"));

        var ran = await Record.ExceptionAsync(() => GhidraServer.StartAsync(longest, Ct));
        var prepared = GhidraServer.PrepareLaunchFolder(tooLong);
        var refused = await Record.ExceptionAsync(() => GhidraServer.StartAsync(tooLong, Ct));

        Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(ran).Message, StringComparison.Ordinal);
        AssertRanUnderTheLongest(longest.LaunchDirectory!, record);
        Assert.Equal(new ServerLaunchFolder(tooLong.LaunchDirectory, OneTooLong), prepared);
        var message = Assert.IsType<IOException>(refused).Message;
        Assert.Contains($"'{tooLong.LaunchDirectory}', from GhidraServerOptions.LaunchDirectory. It cannot: {OneTooLong}.", message, StringComparison.Ordinal);
        Assert.EndsWith(
            "Name a folder this user can write, with a path of at most 234 characters, in GhidraServerOptions.LaunchDirectory.",
            message, StringComparison.Ordinal);
        Assert.False(Directory.Exists(tooLong.LaunchDirectory), "a folder no start takes was made");
    }

    // A folder can be named with a separator at its end, and is as long as without it: counted, the separator had a folder of
    // 234 characters refused as one of 235, over a temp folder java reads whole.
    [Fact]
    public async Task A_launch_folder_named_with_a_separator_at_its_end_is_measured_and_used_without_it()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "java reads its temp folder from TMP on Windows alone");
        using var scene = new Scene();
        var record = Path.Combine(scene.Root, "longest.txt");
        var longest = scene.FolderOfLength(234, "launch");
        var tooLong = scene.FolderOfLength(235, "launch");

        var ran = await Record.ExceptionAsync(() => GhidraServer.StartAsync(
            scene.Options(launchDirectory: longest + Path.DirectorySeparatorChar, java: FakeJava.RecordingItsLaunch(record, 3)), Ct));
        var refused = await Record.ExceptionAsync(() => GhidraServer.StartAsync(scene.Options(launchDirectory: tooLong + Path.DirectorySeparatorChar), Ct));

        Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(ran).Message, StringComparison.Ordinal);
        AssertRanUnderTheLongest(longest, record);
        Assert.Contains(
            $"'{tooLong}', from GhidraServerOptions.LaunchDirectory. It cannot: {OneTooLong}.",
            Assert.IsType<IOException>(refused).Message, StringComparison.Ordinal);
    }

    private const string OneTooLong =
        "its path is 235 characters, and on Windows a start takes one of at most 234: a JVM's temp folder in it is 25 characters " +
        "longer, and java reads that path whole only up to 259";

    // Java ran in a JVM's folder in the launch folder, with that folder's tmp as its temp folder, at the longest path java reads.
    private static void AssertRanUnderTheLongest(string launchFolder, string record)
    {
        var given = FakeJava.ReadRecord(record);
        Assert.Equal(launchFolder, Path.GetDirectoryName(given["CD"]));
        Assert.Matches("^jvm-[0-9a-f]{16}$", Path.GetFileName(given["CD"]));
        Assert.Equal(Path.Combine(given["CD"], "tmp"), given["TMP"]);
        Assert.Equal(259, given["TMP"].Length);
    }

    // 0.7 wrote nothing at a start, so a folder that cannot be written is a new way to fail: the refusal names the
    // option that moves it.
    [Fact]
    public async Task A_launch_folder_that_cannot_be_written_is_refused_with_the_option_that_names_another()
    {
        using var scene = new Scene();
        var aFile = Path.Combine(scene.Root, "a-file");
        await File.WriteAllTextAsync(aFile, "", Ct);
        var options = scene.Options(launchDirectory: Path.Combine(aFile, "launch"));

        var prepared = GhidraServer.PrepareLaunchFolder(options);
        var refused = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

        var jar = GhidraServer.PlanLaunch(options).Jar!.FileName;
        Assert.Contains($"the jar that carries java's classpath, {jar}, is not in it and could not be written", prepared!.Problem, StringComparison.Ordinal);
        var message = Assert.IsType<IOException>(refused).Message;
        Assert.Contains($"'{options.LaunchDirectory}', from GhidraServerOptions.LaunchDirectory", message, StringComparison.Ordinal);
        Assert.Contains("could not be written", message, StringComparison.Ordinal);
        Assert.Contains("Name a folder this user can write", message, StringComparison.Ordinal);
        Assert.EndsWith("in GhidraServerOptions.LaunchDirectory.", message, StringComparison.Ordinal);
    }

    // Error 267 is Windows refusing the folder a process was to start in, in a message that ends on the java's path.
    [Fact]
    public void A_java_Windows_would_not_start_for_its_folder_is_said_to_fail_on_the_folder()
    {
        var forTheFolder = GhidraServer.JavaNotStarted(new Win32Exception(267, "The directory name is invalid."), @"C:\launch", "java.exe, from JAVA_HOME");
        var forTheJava = GhidraServer.JavaNotStarted(new Win32Exception(2, "The system cannot find the file specified."), @"C:\launch", "java.exe, from JAVA_HOME");

        Assert.Equal(
            @"The directory name is invalid. What Windows refused is the folder java was to run in, 'C:\launch', not the java: name another " +
            "in GhidraServerOptions.LaunchDirectory. It tried java.exe, from JAVA_HOME.", forTheFolder);
        Assert.Equal("The system cannot find the file specified. It tried java.exe, from JAVA_HOME.", forTheJava);
    }

    // The server writes the jar's entries back into java.class.path, parted at this character, and Ghidra looks for its
    // classes there: an entry that holds it is two, Ghidra finds none, and the start would wait out its whole timeout.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_server_or_a_Ghidra_under_a_folder_named_with_the_classpath_separator_is_refused_before_java_runs(bool theServer)
    {
        using var scene = new Scene();
        var parted = $"semi{Path.PathSeparator}colon";
        var options = scene.Options(serverUnder: theServer ? parted : "", ghidraUnder: theServer ? "" : parted);

        var measured = Record.Exception(() => GhidraServer.MeasureCommandLine(options));
        var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

        var message = Assert.IsType<InvalidOperationException>(start).Message;
        var entry = Path.Combine(scene.Root, parted, theServer ? Path.Combine("ghidrasharp-server", "lib", "server.jar") : Path.Combine("ghidra", "Ghidra", "Framework", "lib", "framework.jar"));
        Assert.StartsWith($"The classpath entry '{entry}' holds '{Path.PathSeparator}', the character that parts the entries of a classpath.", message, StringComparison.Ordinal);
        Assert.EndsWith($"to a path with no '{Path.PathSeparator}' in it.", message, StringComparison.Ordinal);
        Assert.Equal(message, Assert.IsType<InvalidOperationException>(measured).Message);
    }

    // Ghidra's own launchers refuse an install under such a path, and a server started on one opens no program.
    [Fact]
    public async Task A_Ghidra_under_a_path_with_an_exclamation_mark_is_refused_before_java_runs()
    {
        using var scene = new Scene();
        var options = scene.Options(ghidraUnder: "bang!x");

        var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

        var message = Assert.IsType<InvalidOperationException>(start).Message;
        Assert.StartsWith($"The Ghidra install is at '{options.GhidraInstallDir}', and Ghidra takes no path that holds '!'", message, StringComparison.Ordinal);
        Assert.EndsWith("Use an install under a path with no '!' in it.", message, StringComparison.Ordinal);
    }

    // Windows runs no program whose path is 260 characters or more, and the decompiler is 55 characters below the
    // install: from a root of 205 on Ghidra says the decompiler is not found, and no program opens.
    [Fact]
    public async Task A_Ghidra_one_character_too_deep_for_Windows_to_run_its_decompiler_is_refused_and_the_deepest_it_runs_starts_java()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows limits the path of a program it starts");
        using var scene = new Scene();
        var deepest = scene.Options(ghidraAt: scene.FolderOfLength(204, "ghidra"));
        var tooDeep = scene.Options(ghidraAt: scene.FolderOfLength(205, "ghidra"));

        var ran = await Record.ExceptionAsync(() => GhidraServer.StartAsync(deepest, Ct));
        var refused = await Record.ExceptionAsync(() => GhidraServer.StartAsync(tooDeep, Ct));

        Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(ran).Message, StringComparison.Ordinal);
        var message = Assert.IsType<InvalidOperationException>(refused).Message;
        Assert.StartsWith($"The Ghidra install is at '{tooDeep.GhidraInstallDir}', 205 characters, which puts its decompiler at a path of 260:", message, StringComparison.Ordinal);
        Assert.Contains("Windows starts no program whose path is longer than 259", message, StringComparison.Ordinal);
        Assert.EndsWith("Use an install under a path of at most 204 characters.", message, StringComparison.Ordinal);
    }

    // Ghidra wipes every cache file in its temp folder as it loads, whichever JVM made it, and that folder was the one every
    // JVM of the user inherited: each JVM is handed a folder of its own in the launch folder, its temp folder in it as TMP
    // and TEMP, and the folder goes once the process has, where the JVM left nothing in it.
    [Fact]
    public async Task A_start_hands_java_a_folder_of_its_own_in_the_launch_folder_as_its_temp_folder_and_removes_it_after()
    {
        using var scene = new Scene();
        var record = Path.Combine(scene.Root, "launch.txt");
        var options = scene.Options(java: FakeJava.RecordingItsLaunch(record, 3));

        var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

        Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
        var given = FakeJava.ReadRecord(record);
        var own = Path.GetDirectoryName(given["TMP"])!;
        Assert.Equal(options.LaunchDirectory, Path.GetDirectoryName(own));
        Assert.Matches("^jvm-[0-9a-f]{16}$", Path.GetFileName(own));
        Assert.Equal("tmp", Path.GetFileName(given["TMP"]));
        Assert.Equal(given["TMP"], given["TEMP"]);
        Assert.False(Directory.Exists(own), $"{own} is still there");
        Assert.Equal([GhidraServer.PlanLaunch(options).Jar!.FileName], Directory.EnumerateFileSystemEntries(options.LaunchDirectory!).Select(Path.GetFileName));
    }

    // A JVM writes where it runs what nothing names a place for: a crash report, a dump on a crash, a heap dump, a file an
    // option names relatively. Run in the launch folder, every JVM's went there and stayed; run in its own folder, each is
    // that JVM's, and the line names the jar from there, still relative and plain ASCII.
    [Fact]
    public async Task A_start_runs_java_in_the_JVM_s_own_folder_and_names_the_jar_from_there()
    {
        using var scene = new Scene();
        var record = Path.Combine(scene.Root, "launch.txt");
        var options = scene.Options(java: FakeJava.RecordingItsLaunch(record, 3));
        var jar = GhidraServer.PlanLaunch(options).Jar!.FileName;

        var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

        Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
        var given = FakeJava.ReadRecord(record);
        Assert.Equal(options.LaunchDirectory, Path.GetDirectoryName(given["CD"]));
        Assert.Matches("^jvm-[0-9a-f]{16}$", Path.GetFileName(given["CD"]));
        Assert.Equal(Path.Combine(given["CD"], "tmp"), given["TMP"]);
        var args = given["ARGS"].Split(' ');
        Assert.Equal(["-cp", Path.Combine("..", jar), GhidraServer.MainClass], args[^3..]);
        Assert.DoesNotContain(args, arg => arg.StartsWith("-XX:ErrorFile=", StringComparison.Ordinal) || arg.StartsWith("-XX:ReplayDataFile=", StringComparison.Ordinal));
    }

    // A launch folder can hold the jar and take no new folder. A start ran java in it then, with the temp folder of the process
    // that started it, whose cache files Ghidra's load deletes, and said nothing: it refuses such a folder at any length (B71).
    [Fact]
    [SupportedOSPlatform("windows")]
    public async Task A_launch_folder_that_takes_no_new_folder_is_refused_before_java_runs()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "the folder that holds the jar and takes no folder is made by an access rule");
        using var scene = new Scene();
        var record = Path.Combine(scene.Root, "launch.txt");
        var options = scene.Options(java: FakeJava.RecordingItsLaunch(record, 3));
        var jar = GhidraServer.PlanLaunch(options).Jar!;
        var launch = new DirectoryInfo(jar.WriteTo(options.LaunchDirectory!));
        var noFolders = new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.CreateDirectories, AccessControlType.Deny);
        var rules = launch.GetAccessControl();
        rules.AddAccessRule(noFolders);
        launch.SetAccessControl(rules);
        Exception? start;
        try
        {
            start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));
        }
        finally
        {
            rules.RemoveAccessRule(noFolders);
            launch.SetAccessControl(rules);
        }

        var message = Assert.IsType<IOException>(start).Message;
        Assert.Contains(
            $"'{launch.FullName}', from GhidraServerOptions.LaunchDirectory. It cannot: it takes no new folder, and each JVM runs in a folder of " +
            "its own there. ", message, StringComparison.Ordinal);
        Assert.EndsWith("in GhidraServerOptions.LaunchDirectory.", message, StringComparison.Ordinal);
        Assert.False(File.Exists(record), "java ran");
        Assert.Equal([jar.FileName], launch.EnumerateFileSystemInfos().Select(entry => entry.Name));
    }

    // The launch folder takes the JVM's folder, and what is made in that one is refused, the file that holds it or its temp
    // folder: each start so refused, and each check of the folder, would leave a jvm- folder there for a week.
    [Theory]
    [InlineData("host.lock")]
    [InlineData("tmp")]
    [SupportedOSPlatform("windows")]
    public async Task A_JVM_s_folder_that_cannot_be_made_whole_is_removed_and_the_start_refused_before_java_runs(string refused)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "the folder that takes nothing in it is made by an access rule");
        using var scene = new Scene();
        var record = Path.Combine(scene.Root, "launch.txt");
        var options = scene.Options(java: FakeJava.RecordingItsLaunch(record, 3));
        var jar = GhidraServer.PlanLaunch(options).Jar!;
        var launch = new DirectoryInfo(jar.WriteTo(options.LaunchDirectory!));
        // On the folders made in the launch folder alone, not on itself: a new file is refused there, or a new folder.
        var inNewFolders = new FileSystemAccessRule(
            WindowsIdentity.GetCurrent().User!, refused == "tmp" ? FileSystemRights.CreateDirectories : FileSystemRights.CreateFiles,
            InheritanceFlags.ContainerInherit, PropagationFlags.InheritOnly, AccessControlType.Deny);
        var rules = launch.GetAccessControl();
        rules.AddAccessRule(inNewFolders);
        launch.SetAccessControl(rules);
        ServerLaunchFolder prepared;
        List<string> afterTheCheck;
        Exception? start;
        try
        {
            prepared = GhidraServer.PrepareLaunchFolder(options)!;
            afterTheCheck = Entries();
            start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));
        }
        finally
        {
            rules.RemoveAccessRule(inNewFolders);
            launch.SetAccessControl(rules);
        }

        // The system's message names what was refused, in the JVM's folder, so that folder was made and the rule is this row's.
        var named = new Regex($@"\\jvm-[0-9a-f]{{16}}\\{Regex.Escape(refused)}'");
        Assert.Matches(named, prepared.Problem);
        Assert.Matches(named, Assert.IsType<IOException>(start).Message);
        Assert.False(File.Exists(record), "java ran");
        Assert.Equal([jar.FileName], afterTheCheck);
        Assert.Equal([jar.FileName], Entries());

        List<string> Entries() => [.. launch.EnumerateFileSystemInfos().Select(entry => entry.Name)];
    }

    // A jar, and a JVM's folder, outlived the starts that used them, which a launch folder gathered by the hundred: a start
    // removes those last written more than a week before, but its own jar, which it touches, and the folder of a JVM whose
    // host still holds it; and it leaves every name no start gives. The days are written out, eight and six, because the
    // public texts say a week: a test that read the constant would follow it to any number.
    [Fact]
    public async Task A_start_removes_the_jars_and_JVM_folders_no_start_has_used_for_a_week_and_touches_its_own_jar()
    {
        using var scene = new Scene();
        var options = scene.Options();
        var launch = options.LaunchDirectory!;
        var jar = GhidraServer.PlanLaunch(options).Jar!;
        var ownJar = Path.Combine(jar.WriteTo(launch), jar.FileName);
        var agedJar = Written(launch, "0123456789abcdef.jar");
        var agedDraft = Written(launch, $"0123456789abcdef.jar.{Guid.NewGuid():N}.tmp");
        var recentJar = Written(launch, "fedcba9876543210.jar");
        var recentDraft = Written(launch, $"fedcba9876543210.jar.{Guid.NewGuid():N}.tmp");
        var agedFolder = Directory.CreateDirectory(Path.Combine(launch, "jvm-0123456789abcdef")).FullName;
        Written(agedFolder, "hs_err_pid1.log");
        var recentFolder = Directory.CreateDirectory(Path.Combine(launch, "jvm-00000000fedcba98")).FullName;
        Written(recentFolder, "hs_err_pid3.log");
        var held = JvmFolder.Create(launch, "jvm-fedcba9876543210");
        var looseReport = Written(launch, "hs_err_pid2.log");
        var notes = Directory.CreateDirectory(Path.Combine(launch, "notes")).FullName;
        var eightDaysAgo = DateTime.UtcNow - TimeSpan.FromDays(8);
        var sixDaysAgo = DateTime.UtcNow - TimeSpan.FromDays(6);
        foreach (var file in new[] { ownJar, agedJar, agedDraft, looseReport })
        {
            File.SetLastWriteTimeUtc(file, eightDaysAgo);
        }
        foreach (var folder in new[] { agedFolder, held.Path, notes })
        {
            Directory.SetLastWriteTimeUtc(folder, eightDaysAgo);
        }
        File.SetLastWriteTimeUtc(recentJar, sixDaysAgo);
        File.SetLastWriteTimeUtc(recentDraft, sixDaysAgo);
        Directory.SetLastWriteTimeUtc(recentFolder, sixDaysAgo);
        try
        {
            var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

            Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
            Assert.Equal(
                new[] { ownJar, recentJar, recentDraft, recentFolder, held.Path, looseReport, notes }.Select(Path.GetFileName).Order(StringComparer.Ordinal),
                Directory.EnumerateFileSystemEntries(launch).Select(Path.GetFileName).Order(StringComparer.Ordinal));
            Assert.True(File.GetLastWriteTimeUtc(ownJar) > sixDaysAgo, $"the start's own jar was last written at {File.GetLastWriteTimeUtc(ownJar):O}");
        }
        finally
        {
            held.End(jvmExited: true);
        }
    }

    // The name of a held folder says nothing of what is in it: on Windows a delete of the folder takes every file but the
    // lock, stops there and leaves the name, over a running JVM whose temp files are gone. So the files are looked for.
    [Fact]
    public async Task A_start_leaves_what_is_in_the_folder_of_a_JVM_whose_host_holds_it_however_old()
    {
        using var scene = new Scene();
        var options = scene.Options();
        var held = JvmFolder.Create(Directory.CreateDirectory(options.LaunchDirectory!).FullName, "jvm-fedcba9876543210");
        string[] files = [Written(held.Path, "gc.log"), Written(held.TempPath, "ghidra1.cache")];
        var eightDaysAgo = DateTime.UtcNow - TimeSpan.FromDays(8);
        foreach (var file in files)
        {
            File.SetLastWriteTimeUtc(file, eightDaysAgo);
        }
        Directory.SetLastWriteTimeUtc(held.TempPath, eightDaysAgo);
        Directory.SetLastWriteTimeUtc(held.Path, eightDaysAgo);
        try
        {
            var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

            Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
            Assert.All(files, file => Assert.True(File.Exists(file), $"{file} went from under a JVM whose host holds its folder"));
        }
        finally
        {
            held.End(jvmExited: true);
        }
    }

    // An empty file of this name in the folder, by its full path.
    private static string Written(string folder, string name)
    {
        var path = Path.Combine(folder, name);
        File.WriteAllText(path, "");
        return path;
    }

    /// <summary>A server folder and a Ghidra install with one jar each, which is all a launch reads of them, and a java that exits with 3.</summary>
    private sealed class Scene : IDisposable
    {
        public string Root { get; } = Directory.CreateTempSubdirectory("ghs_launch_").FullName;

        public GhidraServerOptions Options(
            string serverUnder = "", string ghidraUnder = "", string? ghidraAt = null, string? launchDirectory = null, string? java = null)
        {
            var server = Path.Combine(Root, serverUnder, "ghidrasharp-server");
            Write(Path.Combine(server, "lib", "server.jar"));
            var ghidra = ghidraAt ?? Path.Combine(Root, ghidraUnder, "ghidra");
            Write(Path.Combine(ghidra, "Ghidra", "Framework", "lib", "framework.jar"));
            return new GhidraServerOptions
            {
                ServerDirectory = server,
                GhidraInstallDir = ghidra,
                JavaExe = java ?? FakeJava.ExitingWith(3),
                LaunchDirectory = launchDirectory ?? Path.Combine(Root, "launch"),
            };
        }

        /// <summary>A path under the root of exactly <paramref name="length"/> characters that ends in <paramref name="name"/>; nothing is made there.</summary>
        public string FolderOfLength(int length, string name)
        {
            var padding = length - Root.Length - name.Length - 2;
            Assert.True(padding > 0, $"the temp folder's path, {Root}, leaves no room under {length} characters");
            var path = Path.Combine(Root, new string('p', padding), name);
            Assert.Equal(length, path.Length);
            return path;
        }

        public void Dispose() => Directory.Delete(Root, recursive: true);

        private static void Write(string path)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, "");
        }
    }
}
