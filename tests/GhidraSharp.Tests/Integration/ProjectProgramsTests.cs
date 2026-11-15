using System.Security.Cryptography;
using Grpc.Net.Client;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary><c>ListProjectPrograms</c>, and <c>OpenProgram</c> by the path it gives, on a real engine.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ProjectProgramsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // A program in a folder, which no bare name reaches, opens by the path the list gives, in the JVM that listed it,
    // so the list let go of the lock it read under.
    [Fact]
    public async Task A_project_lists_every_program_in_every_folder_and_one_opens_by_its_path()
    {
        var image = X86Image.FiveFunctions();
        var sha = Convert.ToHexStringLower(SHA256.HashData(image));
        var bench = await ToolBench.OpenAsync(image, writable: true);
        string gpr;
        try
        {
            await bench.RunScriptAsync("CopyIntoFolder", """
                import ghidra.app.script.GhidraScript;
                import ghidra.framework.model.DomainFolder;

                public class CopyIntoFolder extends GhidraScript {
                    @Override
                    public void run() throws Exception {
                        DomainFolder older = currentProgram.getDomainFile().getParent().createFolder("older");
                        currentProgram.getDomainFile().copyTo(older, monitor);
                    }
                }
                """);
            using (var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct))
            {
                gpr = lease.Session.GprPath;
            }
            var fromHolder = await bench.ClientCallAsync(c => c.ListProjectProgramsAsync(gpr, Ct));
            Assert.Equal(["/image.bin", "/older/image.bin"], fromHolder.Select(p => p.Path));
        }
        finally
        {
            await bench.DisposeAsync();
        }

        await using var opener = await GhidraServer.StartAsync(ToolBench.RealEngine(), Ct);
        var programs = await opener.Client.ListProjectProgramsAsync(gpr, Ct);
        Assert.Equal(["/image.bin", "/older/image.bin"], programs.Select(p => p.Path));
        Assert.All(programs, p => Assert.Equal(
            ("image.bin", X86Image.Language, sha), (p.Name, p.LanguageId, p.Sha256.ToLowerInvariant())));
        var opened = await opener.Client.OpenProgramAsync("/older/image.bin", projectPath: gpr, ct: Ct);
        Assert.Equal("image.bin", opened.Name);
        var refused = await Assert.ThrowsAsync<GhidraException>(
            () => opener.Client.OpenProgramAsync("/newer/image.bin", projectPath: gpr, ct: Ct));
        Assert.Contains("ListProjectPrograms", refused.Message, StringComparison.Ordinal);
        var several = await Assert.ThrowsAsync<GhidraException>(() => opener.Client.OpenProgramBySha256Async(gpr, sha, ct: Ct));
        Assert.Contains($"2 programs in the project record SHA-256 {sha}; it holds 2: /image.bin (", several.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("/older/image.bin (", several.Message, StringComparison.Ordinal);
    }

    // A caller that knows the binary and not the program's name opened what a list of the project named, before the
    // open took the lock. Taken by hash, the lock comes first.
    [Fact]
    public async Task A_program_opens_by_the_hash_it_records_once_its_project_is_free_and_a_held_project_is_refused()
    {
        var image = X86Image.FiveFunctions();
        var sha = Convert.ToHexStringLower(SHA256.HashData(image));
        var bench = await ToolBench.OpenAsync(image, writable: true);
        string gpr;
        try
        {
            using (var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct))
            {
                gpr = lease.Session.GprPath;
            }
            await using var other = await GhidraServer.StartAsync(ToolBench.RealEngine(), Ct);
            var held = await Assert.ThrowsAsync<GhidraException>(() => other.Client.OpenProgramBySha256Async(gpr, sha, ct: Ct));
            Assert.Contains("Unable to lock project", held.Message, StringComparison.Ordinal);
        }
        finally
        {
            await bench.DisposeAsync();
        }

        await using var opener = await GhidraServer.StartAsync(ToolBench.RealEngine(), Ct);
        var opened = await opener.Client.OpenProgramBySha256Async(gpr, sha.ToUpperInvariant(), writable: true, Ct);
        Assert.Equal(("image.bin", "/image.bin"), (opened.Name, opened.PathInProject));
        var nobody = new string('0', 64);
        var none = await Assert.ThrowsAsync<GhidraException>(() => opener.Client.OpenProgramBySha256Async(gpr, nobody, ct: Ct));
        Assert.Contains($"no program in the project records SHA-256 {nobody}; it holds 1: /image.bin ({sha})", none.Message, StringComparison.OrdinalIgnoreCase);
    }

    // Ghidra's view takes no lock: beside a holder that saved it once left a list without the hash, made the holder's
    // deletes of its old versions fail, and created a folder in a project that had none (B33). The list reads under the
    // project's lock instead, so a held project is refused, as an open of it is, and nothing of it is written.
    [Fact]
    public async Task A_project_another_process_holds_is_refused_by_the_list_with_its_holder_named_and_nothing_of_it_written()
    {
        await using var bench = await ToolBench.OpenAsync(X86Image.FiveFunctions(), writable: true);
        string gpr;
        using (var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct))
        {
            gpr = lease.Session.GprPath;
        }
        await using var other = await GhidraServer.StartAsync(ToolBench.RealEngine(), Ct);

        var before = ProjectFiles(gpr);
        for (var i = 0; i < 20; i++)
        {
            var refused = await Assert.ThrowsAsync<GhidraException>(() => other.Client.ListProjectProgramsAsync(gpr, Ct));
            Assert.Contains("Unable to lock project", refused.Message, StringComparison.Ordinal);
            Assert.Contains($"names user '{Environment.UserName}' on host '", refused.Message, StringComparison.Ordinal);
        }
        Assert.Equal(before, ProjectFiles(gpr));
    }

    // A hash picks a program inside a project. Beside a program path the open went by the hash and dropped the path,
    // and with no project it imported the file, so the server refuses both before it opens anything. The client's
    // method cannot send either, so this goes through the wire.
    [Fact]
    public async Task A_hash_beside_a_program_path_or_with_no_project_is_refused()
    {
        var image = X86Image.FiveFunctions();
        var sha = Convert.ToHexStringLower(SHA256.HashData(image));
        string gpr;
        await using (var bench = await ToolBench.OpenAsync(image, writable: false))
        {
            using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
            gpr = lease.Session.GprPath;
        }
        var file = Path.Combine(Directory.CreateTempSubdirectory("ghs_hash_alone_").FullName, "image.bin");
        await File.WriteAllBytesAsync(file, image, Ct);
        await using var server = await GhidraServer.StartAsync(ToolBench.RealEngine(), Ct);
        using var channel = GrpcChannel.ForAddress($"http://127.0.0.1:{server.Port}");
        var wire = new Protocol.GhidraSharpService.GhidraSharpServiceClient(channel);

        var besideAPath = await wire.OpenProgramAsync(
            new Protocol.OpenProgramRequest { ProjectPath = gpr, ProgramPath = "/image.bin", ProgramSha256 = sha }, cancellationToken: Ct);
        var withNoProject = await wire.OpenProgramAsync(
            new Protocol.OpenProgramRequest { ProgramPath = file, ProgramSha256 = sha }, cancellationToken: Ct);

        Assert.All([besideAPath, withNoProject], reply => Assert.Equal(
            (false, "program_sha256 picks a program in a project: give project_path, and no program_path"),
            (reply.Success, reply.Error)));
    }

    // The project this server has open is read from that open, and the lock the list takes otherwise is held in this
    // same JVM, so a path spelled another way than the open's was refused as held by another process.
    [Fact]
    public async Task A_project_this_server_has_open_lists_under_a_path_spelled_in_another_case()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows paths ignore case");
        await using var bench = await ToolBench.OpenAsync(X86Image.FiveFunctions(), writable: true);
        string gpr;
        using (var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct))
        {
            gpr = lease.Session.GprPath;
        }
        var otherCase = Path.Combine(Path.GetDirectoryName(gpr)!.ToUpperInvariant(), Path.GetFileName(gpr));
        Assert.NotEqual(gpr, otherCase);

        var programs = await bench.ClientCallAsync(c => c.ListProjectProgramsAsync(otherCase, Ct));

        Assert.Equal(["/image.bin"], programs.Select(p => p.Path));
    }

    // Every file and folder of the project, with its size and when it was written.
    private static List<string> ProjectFiles(string gpr)
    {
        var folder = Path.GetDirectoryName(gpr)!;
        return [.. Directory.EnumerateFileSystemEntries(folder, "*", SearchOption.AllDirectories)
            .Select(path => $"{Path.GetRelativePath(folder, path)} {(File.Exists(path) ? new FileInfo(path).Length : -1)} {File.GetLastWriteTimeUtc(path):O}")
            .Order(StringComparer.Ordinal)];
    }
}
