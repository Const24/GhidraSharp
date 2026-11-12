using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>Which java a start runs, and what its files say, on runtimes written here. The environment is passed in, so no test changes this process's.</summary>
public sealed class JavaLocationTests
{
    private const ushort I386 = 0x014C;

    [Fact]
    public void JavaExe_wins_over_JAVA_HOME_and_PATH()
    {
        var root = FakeJava.NewFolder();
        var named = FakeJava.Runtime(Path.Combine(root, "named"));
        var home = Path.Combine(root, "home");
        FakeJava.Runtime(home);
        var onPath = Path.GetDirectoryName(FakeJava.Runtime(Path.Combine(root, "path")))!;

        var java = GhidraServer.LocateJava(new GhidraServerOptions { JavaExe = named }, FakeJava.Environment(home, onPath));

        Assert.Equal((JavaSource.JavaExeOption, named), (java.Source, java.Path));
    }

    [Fact]
    public void JAVA_HOME_wins_over_PATH()
    {
        var root = FakeJava.NewFolder();
        var home = Path.Combine(root, "home");
        var homeJava = FakeJava.Runtime(home);
        var onPath = Path.GetDirectoryName(FakeJava.Runtime(Path.Combine(root, "path")))!;

        var java = GhidraServer.LocateJava(new GhidraServerOptions(), FakeJava.Environment(home, onPath));

        Assert.Equal((JavaSource.JavaHome, homeJava), (java.Source, java.Path));
    }

    // The case a client that passes on only part of the environment makes: the first java on PATH, whatever put it there.
    [Fact]
    public void Without_a_java_under_JAVA_HOME_the_first_folder_on_PATH_that_holds_one_wins()
    {
        var root = FakeJava.NewFolder();
        var empty = Directory.CreateDirectory(Path.Combine(root, "no-java")).FullName;
        var first = FakeJava.Launcher(Path.Combine(root, "first"), I386);
        var second = Path.GetDirectoryName(FakeJava.Runtime(Path.Combine(root, "second")))!;

        var java = GhidraServer.LocateJava(new GhidraServerOptions(), FakeJava.Environment(empty, empty, Path.GetDirectoryName(first)!, second));

        Assert.Equal((JavaSource.PathVariable, first), (java.Source, java.Path));
    }

    [Fact]
    public void A_bare_name_in_JavaExe_is_looked_up_on_PATH()
    {
        var folder = Path.GetDirectoryName(FakeJava.Runtime(FakeJava.NewFolder()))!;

        var java = GhidraServer.LocateJava(new GhidraServerOptions { JavaExe = "java" }, FakeJava.Environment(null, folder));

        Assert.Equal((JavaSource.JavaExeOption, Path.Combine(folder, FakeJava.FileName)), (java.Source, java.Path));
    }

    [Fact]
    public void With_no_java_anywhere_there_is_nothing_to_name()
    {
        var java = GhidraServer.LocateJava(new GhidraServerOptions(), FakeJava.Environment(null, FakeJava.NewFolder()));

        Assert.Equal(new JavaLocation(JavaSource.NotFound, null, null, null), java);
    }

    [Fact]
    public void A_runtime_says_its_version_and_architecture_in_its_release_file()
    {
        var java = GhidraServer.LocateJava(
            new GhidraServerOptions { JavaExe = FakeJava.Runtime(FakeJava.NewFolder(), version: "25.0.1", osArch: "x86_64") }, FakeJava.Environment());

        Assert.Equal(("25.0.1", Architecture.X64), (java.Version, java.Architecture));
    }

    // What the OS loads is the header, so a release file that disagrees with it loses.
    [Fact]
    public void The_executable_header_says_the_architecture_over_the_release_file()
    {
        var java = GhidraServer.LocateJava(
            new GhidraServerOptions { JavaExe = FakeJava.Runtime(FakeJava.NewFolder(), version: "25.0.1", osArch: "x86_64", peMachine: I386) },
            FakeJava.Environment());

        Assert.Equal(Architecture.X86, java.Architecture);
    }

    // The shape some installers leave on PATH: a launcher copied out of its runtime, with no release file beside it.
    [Fact]
    public void A_launcher_with_no_runtime_around_it_is_read_from_its_header()
    {
        var folder = Path.GetDirectoryName(FakeJava.Launcher(Path.Combine(FakeJava.NewFolder(), "launchers"), I386))!;

        var java = GhidraServer.LocateJava(new GhidraServerOptions(), FakeJava.Environment(null, folder));

        Assert.Equal((JavaSource.PathVariable, Architecture.X86), (java.Source, java.Architecture));
    }

    [Fact]
    public void A_java_found_on_PATH_is_described_with_what_its_files_say_and_why_PATH_was_reached()
    {
        var launcher = FakeJava.Launcher(Path.Combine(FakeJava.NewFolder(), "launchers"), I386);
        var environment = FakeJava.Environment(null, Path.GetDirectoryName(launcher)!);

        var said = GhidraServer.DescribeJava(GhidraServer.LocateJava(new GhidraServerOptions(), environment), environment);

        Assert.Equal($"{launcher} (32-bit x86), the first java on PATH, as JAVA_HOME is not set", said);
    }

    [Fact]
    public async Task A_start_that_exits_before_listening_names_the_java_it_ran()
    {
        var java = FakeJava.ExitingWith(3);
        var options = new GhidraServerOptions { JavaExe = java, ArgFile = ArgFile() };

        var failed = await Assert.ThrowsAsync<InvalidOperationException>(() => GhidraServer.StartAsync(options, TestContext.Current.CancellationToken));

        Assert.Contains($"exited with code 3 before listening. It ran {java}, named by GhidraServerOptions.JavaExe.", failed.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_java_that_cannot_be_started_is_named_with_what_chose_it()
    {
        var missing = Path.Combine(FakeJava.NewFolder(), "jdk", "bin", FakeJava.FileName);
        var options = new GhidraServerOptions { JavaExe = missing, ArgFile = ArgFile() };

        var failed = await Assert.ThrowsAsync<Win32Exception>(() => GhidraServer.StartAsync(options, TestContext.Current.CancellationToken));

        Assert.Contains($"It tried {missing}, named by GhidraServerOptions.JavaExe.", failed.Message, StringComparison.Ordinal);
    }

    private static string ArgFile()
    {
        var path = Path.Combine(FakeJava.NewFolder(), "server.args");
        File.WriteAllText(path, "-cp\nnothing\nsome.Main\n");
        return path;
    }
}
