using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// The files a request names. A started server's java runs in a folder of the start's own, so its client sends each
/// path whole, as this process reads it; a client connected to a server someone else started sends what it was given,
/// for that server to read where it runs (B-D-1).
/// </summary>
public sealed class RequestPathContractTests
{
    private static readonly string Image = Path.Combine("images", "image.bin");
    private static readonly string Project = Path.Combine("projects", "p.gpr");
    private static readonly string Script = Path.Combine("scripts", "Hello.java");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_client_of_a_started_server_sends_each_file_by_its_full_path()
    {
        var sent = await SentAsync(started: true);

        Assert.Equal(
            [
                $"open program: {Path.GetFullPath(Image)}",
                "open project: ",
                // With a project named, the program is a name in it and no file.
                "open program: /folder/image.bin",
                $"open project: {Path.GetFullPath(Project)}",
                "open program: ",
                $"open project: {Path.GetFullPath(Project)}",
                $"create binary: {Path.GetFullPath(Image)}",
                $"create location: {Path.GetFullPath("projects")}",
                $"list project: {Path.GetFullPath(Project)}",
                $"script: {Path.GetFullPath(Script)}",
            ],
            sent);
    }

    [Fact]
    public async Task A_client_connected_to_a_server_it_did_not_start_sends_each_path_as_given()
    {
        var sent = await SentAsync(started: false);

        Assert.Equal(
            [
                $"open program: {Image}",
                "open project: ",
                "open program: /folder/image.bin",
                $"open project: {Project}",
                "open program: ",
                $"open project: {Project}",
                $"create binary: {Image}",
                "create location: projects",
                $"list project: {Project}",
                $"script: {Script}",
            ],
            sent);
    }

    private static async Task<List<string>> SentAsync(bool started)
    {
        var engine = new Recording();
        await using var server = await FakeServer.StartAsync(engine);
        using var watch = new ServerCallWatch(_ => { }, (failure, _) => Task.FromResult<Exception>(failure), callLimit: null);
        await using var ofAStart = started ? GhidraClient.ConnectWatched(server.Url, watch) : null;
        var client = ofAStart ?? server.Client;

        await client.OpenProgramAsync(Image, ct: Ct);
        await client.OpenProgramAsync("/folder/image.bin", projectPath: Project, ct: Ct);
        await client.OpenProgramBySha256Async(Project, "00", ct: Ct);
        await client.CreateProjectAsync(Image, "projects", "p", ct: Ct);
        await client.ListProjectProgramsAsync(Project, Ct);
        await client.RunScriptAsync(Script, ct: Ct);
        return engine.Sent;
    }

    private sealed class Recording : CurrentWireFake
    {
        public List<string> Sent { get; } = [];

        public override Task<OpenProgramReply> OpenProgram(OpenProgramRequest request, ServerCallContext context)
        {
            Sent.Add("open program: " + request.ProgramPath);
            Sent.Add("open project: " + request.ProjectPath);
            return Task.FromResult(new OpenProgramReply { Success = true, PathInProject = "/folder/image.bin" });
        }

        public override Task<OpenProgramReply> CreateProject(CreateProjectRequest request, ServerCallContext context)
        {
            Sent.Add("create binary: " + request.BinaryPath);
            Sent.Add("create location: " + request.ProjectLocation);
            return Task.FromResult(new OpenProgramReply { Success = true });
        }

        public override Task<ListProjectProgramsReply> ListProjectPrograms(ListProjectProgramsRequest request, ServerCallContext context)
        {
            Sent.Add("list project: " + request.ProjectPath);
            return Task.FromResult(new ListProjectProgramsReply { Success = true });
        }

        public override Task<RunScriptReply> RunScript(RunScriptRequest request, ServerCallContext context)
        {
            Sent.Add("script: " + request.ScriptPath);
            return Task.FromResult(new RunScriptReply { Success = true });
        }
    }
}
