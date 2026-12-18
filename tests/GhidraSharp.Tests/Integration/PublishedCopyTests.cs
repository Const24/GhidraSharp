using System.Text.Json;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Xunit.Sdk;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A published MCP server has to run on its own Java server, or rebuilding this tree changes the server
/// under every session started from the copy (D29). Publishes this checkout's build to a temp folder,
/// then asks the JVM itself, through its class-load log, where every class came from.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class PublishedCopyTests
{
#if DEBUG
    internal const string Configuration = "Debug";
#else
    internal const string Configuration = "Release";
#endif
    internal const string Dll = "Const24.GhidraSharp.Mcp.dll";

    // A Latin-1 letter, two CJK characters and a space: no ANSI code page writes them all.
    private const string OutsideEveryAnsiCodePage = "t\u00f6\u00f6l \u5de5\u5177";

    [Fact]
    public async Task A_published_copy_runs_from_its_own_java_server_however_it_is_located()
    {
        var (repo, project, ghidra) = RequireBuiltCheckout();
        var ct = TestContext.Current.CancellationToken;

        var work = Directory.CreateTempSubdirectory("ghs_published_").FullName;
        var copyName = $"copy-{Guid.NewGuid():N}";
        // Under a folder no ANSI code page writes, as a publish into a profile named so is: the publish hands Gradle
        // the folder in a variable, and the tool reads the argfile it leaves there itself, as UTF-8 (B55).
        var copy = Path.Combine(work, OutsideEveryAnsiCodePage, copyName);
        try
        {
            var argFile = await PublishAsync(repo, project, copy);
            AssertClasspathStaysOutOfTheDevTree(argFile, copyName, ghidra, repo);

            // The version comes from the jar's manifest, so a launch from loose classes reports none.
            var jar = Assert.Single(Directory.GetFiles(Path.Combine(copy, "ghidrasharp-server", "lib"), "GhidraSharpServer-*.jar"));
            await using (var server = await GhidraServer.StartAsync(
                new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra, LaunchDirectory = Path.Combine(work, "launch") }, ct))
            {
                var ping = await server.Client.PingAsync(ct);
                Assert.Equal(Path.GetFileNameWithoutExtension(jar)["GhidraSharpServer-".Length..], ping.ServerVersion);
            }

            var ownServer = $"{copyName}/ghidrasharp-server";
            var viaArgFile = await ClassSourcesOfARunAsync(work, Dotnet(copy), ["--argfile", argFile, "--ghidra", ghidra]);
            AssertRanOnlyFrom(ownServer, repo, viaArgFile);

            // The search for strangers has to be able to refuse. Nothing in a healthy run gets past the
            // classpath and the main class to reach it, so it reads these same lines with the copy named
            // as the dev tree (by name alone: the temp path can be spelled shorter than the JVM logs it),
            // then with one line from Gradle's cache added.
            Assert.Throws<TrueException>(() => AssertRanOnlyFrom(ownServer, devTree: copyName, viaArgFile));
            Assert.Throws<TrueException>(() => AssertRanOnlyFrom(ownServer, repo,
                [.. viaArgFile, "[0.9s][info][class,load] Stray source: file:/C:/Users/me/.gradle/caches/modules-2/stray.jar"]));

            // No flag naming the server at all: the resolver finds it beside the dll.
            AssertRanOnlyFrom(ownServer, repo, await ClassSourcesOfARunAsync(work, Dotnet(copy), ["--ghidra", ghidra]));
        }
        finally
        {
            TryDelete(work);
        }
    }

    [Fact]
    public async Task GHIDRASHARP_SERVER_DIR_moves_a_copy_found_beside_the_dll_but_not_one_that_names_its_server()
    {
        var (repo, project, ghidra) = RequireBuiltCheckout();

        var work = Directory.CreateTempSubdirectory("ghs_published_").FullName;
        var copyName = $"copy-{Guid.NewGuid():N}";
        var copy = Path.Combine(work, copyName);
        try
        {
            await PublishAsync(repo, project, copy);
            var ownServer = Path.Combine(copy, "ghidrasharp-server");
            var otherName = $"other-{Guid.NewGuid():N}";
            var otherServer = Path.Combine(work, otherName);
            CopyTree(ownServer, otherServer);

            AssertRanOnlyFrom($"{copyName}/ghidrasharp-server", repo,
                await ClassSourcesOfARunAsync(work, Dotnet(copy), ["--server-dir", ownServer, "--ghidra", ghidra], serverDirVariable: otherServer));

            // The launch the docs warn about, and the control that the variable reached the launch at all.
            AssertRanOnlyFrom(otherName, repo,
                await ClassSourcesOfARunAsync(work, Dotnet(copy), ["--ghidra", ghidra], serverDirVariable: otherServer));
        }
        finally
        {
            TryDelete(work);
        }
    }

    [Fact]
    public async Task A_published_copy_that_names_its_own_server_is_told_nothing_was_passed_over()
    {
        // The launch the docs recommend names the folder the copy would find beside itself anyway. The report that
        // exists to show a stale server winning said a server had lost, on every such launch.
        var (repo, project, ghidra) = RequireBuiltCheckout();

        var work = Directory.CreateTempSubdirectory("ghs_published_").FullName;
        var copy = Path.Combine(work, $"copy-{Guid.NewGuid():N}");
        try
        {
            var argFile = await PublishAsync(repo, project, copy);
            var ownServer = Path.Combine(copy, "ghidrasharp-server");

            Assert.Empty(await PassedOverAsync(work, Dotnet(copy), ["--server-dir", ownServer, "--ghidra", ghidra]));
            Assert.Empty(await PassedOverAsync(work, Dotnet(copy), ["--server-dir", ownServer + "/", "--ghidra", ghidra]));
            Assert.Empty(await PassedOverAsync(work, Dotnet(copy), ["--argfile", argFile, "--ghidra", ghidra]));
            Assert.Empty(await PassedOverAsync(work, Dotnet(copy), ["--ghidra", ghidra], serverDirVariable: ownServer));

            // The control that this reply can name a loser: a server elsewhere still beats the one beside the dll.
            var other = Directory.CreateDirectory(Path.Combine(work, "other", "lib")).Parent!.FullName;
            Assert.Equal([ownServer], await PassedOverAsync(work, Dotnet(copy), ["--ghidra", ghidra], serverDirVariable: other));
        }
        finally
        {
            TryDelete(work);
        }
    }

    // --no-build: the publish reuses the build this suite already ran from, which keeps it in seconds.
    internal static (string Repo, string Project, string Ghidra) RequireBuiltCheckout()
    {
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var repo = RepoLayout.Root;
        Prerequisite.Require(
            !string.IsNullOrEmpty(ghidra) && !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME")) && repo is not null,
            "set GHIDRA_INSTALL_DIR + JAVA_HOME, and run from the repo");
        Prerequisite.Require(CommandLine.IsAvailable("dotnet"), "dotnet is not on PATH");
        var project = Path.Combine(repo!, "src", "GhidraSharp.Mcp");
        Prerequisite.Require(
            File.Exists(Path.Combine(project, "bin", Configuration, "net10.0", Dll)),
            $"no {Configuration} build in the source tree to publish; a build under --artifacts-path leaves none");
        return (repo!, project, ghidra!);
    }

    // Hands back the argfile the publish left beside the dll.
    private static async Task<string> PublishAsync(string repo, string project, string copy)
    {
        var (exit, output) = await CommandLine.RunAsync(
            "dotnet", ["publish", project, "-c", Configuration, "--no-build", "-o", copy, "-nr:false"], repo);
        Assert.True(exit == 0, output);

        var argFile = Path.Combine(copy, "ghidrasharp-server", "ghidrasharp-java.args");
        Assert.True(File.Exists(argFile), "dotnet publish left no argfile beside the dll:\n" + output);
        return argFile;
    }

    private static void AssertClasspathStaysOutOfTheDevTree(string argFile, string copyName, string ghidra, string repo)
    {
        var lines = File.ReadAllLines(argFile);
        Assert.Equal("-cp", lines[0]);
        var entries = lines[1].Trim('"').Split(Path.PathSeparator);
        Assert.NotEmpty(entries);

        var stranger = entries.Where(e =>
            !File.Exists(e)
            || IsInside(e, repo)
            || !(Forward(e).Contains($"/{copyName}/ghidrasharp-server/lib/", StringComparison.OrdinalIgnoreCase) || IsInside(e, ghidra))).ToList();
        Assert.True(stranger.Count == 0, "classpath entries outside the copy and the Ghidra install: " + string.Join("; ", stranger));
    }

    // How a published copy is started: its dll under dotnet. An installed tool is started by its own command.
    private static string[] Dotnet(string copy) => ["dotnet", Path.Combine(copy, Dll)];

    // Serves a real program from the copy and hands back the " source: " lines of every JVM that ran. command is what
    // starts the copy and the arguments that come before its own.
    internal static async Task<List<string>> ClassSourcesOfARunAsync(string work, string[] command, string[] locator, string? serverDirVariable = null)
    {
        var ct = TestContext.Current.CancellationToken;
        var run = Directory.CreateDirectory(Path.Combine(work, $"run-{Guid.NewGuid():N}")).FullName;
        var image = Path.Combine(run, "image.bin");
        await File.WriteAllBytesAsync(image, RawImage(), ct);
        // A start runs each JVM in a folder of its own in the launch folder (B70), this run's, and each writes its log there,
        // which the JVM's dispose leaves.
        var launch = Path.Combine(run, "launch");

        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = command[0],
            Arguments = [.. command[1..], .. locator, "--data-dir", Path.Combine(run, "data"), "--launch-dir", launch],
            WorkingDirectory = run,
            EnvironmentVariables = new Dictionary<string, string?>
            {
                // Relative, resolved against the JVM's working directory: the colon of a drive letter
                // would end -Xlog's file option.
                ["JAVA_TOOL_OPTIONS"] = "-Xlog:class+load:file=class-load-%p.log",
                ["GHIDRASHARP_SERVER_DIR"] = serverDirVariable,
                ["GHIDRASHARP_ENGINE"] = null,
                ["GHIDRA_INSTALL_DIR"] = null,
            },
        });
        await using (var client = await McpClient.CreateAsync(transport, cancellationToken: ct))
        {
            var opened = JsonSerializer.Deserialize<JsonElement>(await CallAsync(client, "open_program", new()
            {
                ["program"] = image,
                ["languageId"] = "SuperH:BE:32:SH-2",
                ["baseAddress"] = "0x1000",
            }));
            Assert.True(opened.GetProperty("functions").GetInt32() > 0, opened.ToString());

            await CallAsync(client, "decompile", new()
            {
                ["programId"] = opened.GetProperty("program_id").GetString(),
                ["address"] = "0x1000",
            });
        }

        // Each JVM wrote its own log, in its own folder.
        return [.. Directory.GetFiles(launch, "class-load-*.log", SearchOption.AllDirectories).SelectMany(ReadShared).Where(l => l.Contains(" source: ", StringComparison.Ordinal))];
    }

    // What the copy's own server_info says it passed over.
    private static async Task<List<string?>> PassedOverAsync(string work, string[] launch, string[] locator, string? serverDirVariable = null)
    {
        var (info, _) = await ServerInfoAsync(work, launch, locator, serverDirVariable);
        return [.. info.GetProperty("server").GetProperty("passed_over").EnumerateArray().Select(p => p.GetString())];
    }

    // The copy's own server_info, and the version its handshake names. That call starts no JVM.
    internal static async Task<(JsonElement Info, string? HandshakeVersion)> ServerInfoAsync(
        string work, string[] launch, string[] locator, string? serverDirVariable = null)
    {
        var ct = TestContext.Current.CancellationToken;
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = launch[0],
            // Its launch check makes sure of the jar in the launch folder, as a start does: in this run's, not the user's.
            Arguments = [.. launch[1..], .. locator, "--data-dir", Path.Combine(work, $"run-{Guid.NewGuid():N}"), "--launch-dir", Path.Combine(work, "launch")],
            WorkingDirectory = work,
            EnvironmentVariables = new Dictionary<string, string?> { ["GHIDRASHARP_SERVER_DIR"] = serverDirVariable },
        });
        await using var client = await McpClient.CreateAsync(transport, cancellationToken: ct);
        return (JsonSerializer.Deserialize<JsonElement>(await CallAsync(client, "server_info", [])), client.ServerInfo?.Version);
    }

    internal static void AssertRanOnlyFrom(string serverFolder, string devTree, List<string> sources)
    {
        // The one line every launch must have is the positive control: with no such line, an empty log
        // would pass the search for strangers below.
        var main = Assert.Single(sources, l => l.Contains("server.GhidraSharpServer source: file:", StringComparison.Ordinal));
        Assert.Contains($"/{serverFolder}/lib/", main, StringComparison.OrdinalIgnoreCase);
        var stranger = sources.FirstOrDefault(l => ClassLoadLog.CameFrom(l, devTree) || l.Contains("/.gradle/", StringComparison.OrdinalIgnoreCase));
        Assert.True(stranger is null, "a class came from the dev tree or Gradle's cache: " + stranger);
    }

    private static async Task<string> CallAsync(McpClient client, string tool, Dictionary<string, object?> args)
    {
        var result = await client.CallToolAsync(tool, args, cancellationToken: TestContext.Current.CancellationToken);
        var text = Assert.Single(result.Content.OfType<TextContentBlock>()).Text;
        Assert.True(result.IsError != true, $"{tool}: {text}");
        return text;
    }

    // SH-2 big-endian NOPs: no container and no analysis worth waiting for, on the real engine all the same.
    private static byte[] RawImage()
    {
        var bytes = new byte[4096];
        for (var i = 1; i < bytes.Length; i += 2)
        {
            bytes[i] = 0x09;
        }
        return bytes;
    }

    private static void CopyTree(string from, string to)
    {
        foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
        {
            var target = Path.Combine(to, Path.GetRelativePath(from, file));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target);
        }
    }

    private static string Forward(string path) => path.Replace('\\', '/');

    private static bool IsInside(string path, string directory) =>
        Forward(path).StartsWith(Forward(directory).TrimEnd('/') + "/", StringComparison.OrdinalIgnoreCase);

    // The JVM may still be going down when this reads, with the file open.
    private static IEnumerable<string> ReadShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        while (reader.ReadLine() is { } line)
        {
            yield return line;
        }
    }

    internal static void TryDelete(string directory)
    {
        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A JVM going down can hold a file for a moment longer; a temp folder is not worth a failure.
        }
    }
}
