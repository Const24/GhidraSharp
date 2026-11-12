using System.Security.Cryptography;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary><c>ListProjectPrograms</c>, and <c>OpenProgram</c> by the path it gives, on a real engine.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ProjectProgramsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // The list is read without the project's lock, so a project another process holds open is listed as well,
    // and a program in a folder, which no bare name reaches, opens by its path once the project is free.
    [Fact]
    public async Task A_project_another_process_holds_lists_every_program_in_every_folder_and_one_opens_by_its_path()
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

            await using var other = await GhidraServer.StartAsync(ToolBench.RealEngine(), Ct);
            var programs = await other.Client.ListProjectProgramsAsync(gpr, Ct);

            Assert.Equal(["/image.bin", "/older/image.bin"], programs.Select(p => p.Path));
            Assert.All(programs, p => Assert.Equal(
                ("image.bin", X86Image.Language, sha), (p.Name, p.LanguageId, p.Sha256.ToLowerInvariant())));
        }
        finally
        {
            await bench.DisposeAsync();
        }

        await using var opener = await GhidraServer.StartAsync(ToolBench.RealEngine(), Ct);
        var opened = await opener.Client.OpenProgramAsync("/older/image.bin", projectPath: gpr, ct: Ct);
        Assert.Equal("image.bin", opened.Name);
        var refused = await Assert.ThrowsAsync<GhidraException>(
            () => opener.Client.OpenProgramAsync("/newer/image.bin", projectPath: gpr, ct: Ct));
        Assert.Contains("ListProjectPrograms", refused.Message, StringComparison.Ordinal);
    }
}
