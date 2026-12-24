using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Protocol;
using Google.Protobuf.Reflection;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// The gate before a client's first call: a server that speaks an older wire gets nothing but <c>Ping</c>, and the number
/// both sides compare moves with the proto (B52).
/// </summary>
public sealed class WireRevisionTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // What 0.7.0 did with an import plan: read the request without the fields it did not know, and imported with none of it.
    [Fact]
    public async Task A_server_that_names_no_revision_is_refused_before_an_import_plan_reaches_it()
    {
        var old = new CountingFake(revision: 0);
        await using var fake = await FakeServer.StartAsync(old);

        var refused = await Assert.ThrowsAsync<GhidraServerTooOldException>(() => fake.Client.CreateProjectAsync(
            "image.bin", "projects", "project", plan: new ImportPlan { CodeSeeds = ["0x1000"] }, ct: Ct));

        Assert.Equal(0, old.Calls);
        Assert.Contains("version 0.7.0", refused.Message, StringComparison.Ordinal);
    }

    // A server one revision behind names one, and still drops what it does not know of the request.
    [Fact]
    public async Task A_server_of_the_revision_before_is_refused_before_an_import_plan_reaches_it()
    {
        var old = new CountingFake(GhidraClient.WireRevision - 1);
        await using var fake = await FakeServer.StartAsync(old);

        await Assert.ThrowsAsync<GhidraServerTooOldException>(() => fake.Client.CreateProjectAsync(
            "image.bin", "projects", "project", plan: new ImportPlan { CodeSeeds = ["0x1000"] }, ct: Ct));

        Assert.Equal(0, old.Calls);
    }

    [Fact]
    public async Task A_sweep_is_held_back_from_that_server_as_a_call_is()
    {
        var old = new CountingFake(revision: 0);
        await using var fake = await FakeServer.StartAsync(old);

        await Assert.ThrowsAsync<GhidraServerTooOldException>(async () =>
        {
            await foreach (var _ in fake.Client.DecompileManyAsync(all: true, ct: Ct))
            {
            }
        });

        Assert.Equal(0, old.Calls);
    }

    // Ping is how a caller finds out what it is talking to, so it is the one call an older server still answers.
    [Fact]
    public async Task Ping_reads_an_older_server_and_opens_nothing()
    {
        var old = new CountingFake(revision: 0);
        await using var fake = await FakeServer.StartAsync(old);

        Assert.Equal("0.7.0", (await fake.Client.PingAsync(Ct)).ServerVersion);

        await Assert.ThrowsAsync<GhidraServerTooOldException>(() => fake.Client.CloseProgramAsync(Ct));
        Assert.Equal(0, old.Calls);
    }

    // A server ahead of the client only knows more: what this client sends, it reads whole.
    [Fact]
    public async Task A_server_of_a_later_revision_is_taken()
    {
        var newer = new CountingFake(GhidraClient.WireRevision + 1);
        await using var fake = await FakeServer.StartAsync(newer);

        await fake.Client.CloseProgramAsync(Ct);

        Assert.Equal(1, newer.Calls);
    }

    [Fact]
    public async Task First_calls_made_together_ask_once_and_the_one_that_leaves_does_not_end_it_for_the_rest()
    {
        var slow = new CountingFake(GhidraClient.WireRevision) { PingWaitsFor = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        await using var fake = await FakeServer.StartAsync(slow);
        using var leaves = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        var first = fake.Client.CloseProgramAsync(leaves.Token);
        await slow.Asked.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        var second = fake.Client.CloseProgramAsync(Ct);
        var third = fake.Client.CloseProgramAsync(Ct);
        await leaves.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        slow.PingWaitsFor.SetResult();
        await second;
        await third;

        Assert.Equal(1, slow.Pings);
        Assert.Equal(2, slow.Calls);
    }

    // A server that was not there says nothing about its wire, and the answer kept would refuse it forever.
    [Fact]
    public async Task A_ping_that_found_no_server_is_asked_again_by_the_next_call()
    {
        var late = new CountingFake(GhidraClient.WireRevision) { PingsToFail = 1 };
        await using var fake = await FakeServer.StartAsync(late);

        var unreachable = await Assert.ThrowsAsync<GhidraException>(() => fake.Client.CloseProgramAsync(Ct));
        await fake.Client.CloseProgramAsync(Ct);

        Assert.IsNotType<GhidraServerTooOldException>(unreachable);
        Assert.Equal(2, late.Pings);
        Assert.Equal(1, late.Calls);
    }

    // What answers at an address after a server went away need not be the server that passed.
    [Fact]
    public async Task A_call_that_found_no_server_has_the_next_one_ask_again()
    {
        var restarted = new CountingFake(GhidraClient.WireRevision) { CallToFail = 2 };
        await using var fake = await FakeServer.StartAsync(restarted);

        await fake.Client.CloseProgramAsync(Ct);
        Assert.Equal(1, restarted.Pings);
        await Assert.ThrowsAsync<GhidraException>(() => fake.Client.CloseProgramAsync(Ct));
        await fake.Client.CloseProgramAsync(Ct);

        Assert.Equal(2, restarted.Pings);
    }

    // A sweep's replies come through a reader, not the one reply a call awaits, and a server can go away under either.
    [Fact]
    public async Task A_sweep_that_found_no_server_has_the_next_call_ask_again()
    {
        var restarted = new CountingFake(GhidraClient.WireRevision) { SweepFails = true };
        await using var fake = await FakeServer.StartAsync(restarted);

        await fake.Client.CloseProgramAsync(Ct);
        Assert.Equal(1, restarted.Pings);
        await Assert.ThrowsAsync<GhidraException>(async () =>
        {
            await foreach (var _ in fake.Client.DecompileManyAsync(all: true, ct: Ct))
            {
            }
        });
        await fake.Client.CloseProgramAsync(Ct);

        Assert.Equal(2, restarted.Pings);
    }

    // The ask gives up after two minutes, and a caller's own Ping is the way to wait longer for a server still loading.
    [Fact]
    public async Task A_ping_the_caller_made_is_the_answer_the_next_call_would_have_asked_for()
    {
        var current = new CountingFake(GhidraClient.WireRevision);
        await using var fake = await FakeServer.StartAsync(current);

        await fake.Client.PingAsync(Ct);
        await fake.Client.CloseProgramAsync(Ct);

        Assert.Equal(1, current.Pings);
        Assert.Equal(1, current.Calls);
    }

    // The number is only as good as the habit of raising it. This holds what is sent, as the client's generated code has
    // it: a field or an rpc added, taken out, renumbered or retyped changes the hash, and the fix for a red run is to raise
    // WireRevisionGate.Revision and server/src/main/resources/wire-revision by one and pin the pair again here, or, while
    // the number is not yet published, to pin the pair again alone. A comment or a field's name changes nothing sent, and
    // nothing here.
    [Fact]
    public void The_revision_is_pinned_to_what_the_proto_sends()
    {
        var now = (GhidraClient.WireRevision, WireHash(GhidrasharpReflection.Descriptor));

        Assert.True(now == (2, "e33dea535f9ae308ab07e88f2dc5c87074ff42ec394522958d4dcc6fee69f0d1"), $"What is sent changed, or the revision did, and the pair is now {now}.");
    }

    // The changelog told whoever writes a server or a test double to answer wire revision 1 after the revision went to 2, and
    // a double written by it is refused every call. The newest sentence is the first, as the file runs newest first.
    [Fact]
    public void The_changelog_names_the_revision_a_server_s_Ping_must_answer()
    {
        var root = RepoLayout.Root;
        Prerequisite.Require(root is not null, "needs this checkout's docs, beside the source this test was built from");
        var said = Regex.Match(
            File.ReadAllText(Path.Combine(root!, "CHANGELOG.md")),
            @"`wire_revision`\s+in\s+`PingReply`\*\*\s+to\s+at\s+least\s+`GhidraClient\.WireRevision`,\s+which\s+is\s+(\d+)\s+in\s+this\s+release");
        Assert.True(said.Success, "CHANGELOG.md has no sentence on the wire_revision a server's PingReply must set, and the number it is in this release");

        Assert.Equal(GhidraClient.WireRevision.ToString(System.Globalization.CultureInfo.InvariantCulture), said.Groups[1].Value);
    }

    [Fact]
    public void The_server_answers_the_number_the_client_compares()
    {
        var resource = Path.Combine(RepoLayout.Root!, "server", "src", "main", "resources", "wire-revision");

        Assert.Equal(GhidraClient.WireRevision.ToString(System.Globalization.CultureInfo.InvariantCulture), File.ReadAllText(resource).Trim());
    }

    private static string WireHash(FileDescriptor file)
    {
        var lines = new List<string>();
        var messages = new Queue<MessageDescriptor>(file.MessageTypes);
        var enums = new List<EnumDescriptor>(file.EnumTypes);
        while (messages.TryDequeue(out var message))
        {
            lines.Add(message.FullName);
            lines.AddRange(message.Fields.InFieldNumberOrder().Select(f =>
                $"{message.FullName}#{f.FieldNumber} {(f.IsRepeated ? "repeated " : "")}{(f.HasPresence ? "present " : "")}{f.FieldType}" +
                $" {(f.FieldType is FieldType.Message or FieldType.Group ? f.MessageType.FullName : f.FieldType == FieldType.Enum ? f.EnumType.FullName : "")}" +
                $" {f.RealContainingOneof?.Name}"));
            enums.AddRange(message.EnumTypes);
            foreach (var nested in message.NestedTypes)
            {
                messages.Enqueue(nested);
            }
        }
        lines.AddRange(enums.SelectMany(e => e.Values.Select(v => $"{e.FullName}={v.Number}")));
        lines.AddRange(file.Services.SelectMany(s => s.Methods.Select(m =>
            $"{s.FullName}/{m.Name} {(m.IsClientStreaming ? "stream " : "")}{m.InputType.FullName} -> {(m.IsServerStreaming ? "stream " : "")}{m.OutputType.FullName}")));
        lines.Sort(StringComparer.Ordinal);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', lines))));
    }

    /// <summary>A server that says the revision it is given and counts what reaches it.</summary>
    private sealed class CountingFake(int revision) : ProtoSvc.GhidraSharpServiceBase
    {
        private int _pings;
        private int _calls;

        public int Pings => Volatile.Read(ref _pings);

        /// <summary>Calls other than Ping that arrived.</summary>
        public int Calls => Volatile.Read(ref _calls);

        public TaskCompletionSource Asked { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource? PingWaitsFor { get; init; }

        public int PingsToFail { get; init; }

        /// <summary>Which call, counted from 1, finds the server gone.</summary>
        public int CallToFail { get; init; }

        /// <summary>A sweep finds the server gone.</summary>
        public bool SweepFails { get; init; }

        public override async Task<PingReply> Ping(PingRequest request, ServerCallContext context)
        {
            var nth = Interlocked.Increment(ref _pings);
            Asked.TrySetResult();
            if (PingWaitsFor is not null)
            {
                await PingWaitsFor.Task.WaitAsync(context.CancellationToken);
            }
            return nth <= PingsToFail
                ? throw new RpcException(new Status(StatusCode.Unavailable, "not here yet"))
                : new PingReply { Message = "pong", GhidraVersion = "12.2", ServerVersion = revision == 0 ? "0.7.0" : "", WireRevision = revision };
        }

        public override Task<OpenProgramReply> CreateProject(CreateProjectRequest request, ServerCallContext context)
        {
            Interlocked.Increment(ref _calls);
            return Task.FromResult(new OpenProgramReply { Success = true, ProgramName = "image.bin" });
        }

        public override Task DecompileFunctions(DecompileFunctionsRequest request, IServerStreamWriter<DecompileReply> responseStream, ServerCallContext context)
        {
            Interlocked.Increment(ref _calls);
            return SweepFails ? throw new RpcException(new Status(StatusCode.Unavailable, "gone")) : Task.CompletedTask;
        }

        public override Task<AckReply> CloseProgram(CloseProgramRequest request, ServerCallContext context) =>
            Interlocked.Increment(ref _calls) == CallToFail
                ? throw new RpcException(new Status(StatusCode.Unavailable, "gone"))
                : Task.FromResult(new AckReply { Success = true });
    }
}
