using System.Diagnostics;
using System.Globalization;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What a caller is told when the program it is working on is not what it thinks. Every test here says
/// which false picture it would catch, because a reply that sounds fine is the whole failure.
/// </summary>
[Trait("Category", "Integration")]
[Collection(SerialCore.Name)]
public sealed class HonestLossTests
{
    private const string Sh2 = "SuperH:BE:32:SH-2";
    private const string Base = "0x1000";

    private static string WriteImage(string dir, string name, byte fill = 0)
    {
        var bytes = new byte[0x400];
        Array.Fill(bytes, fill);
        for (var i = 0; i < 0x10; i += 2)
        {
            bytes[i] = 0x00;
            bytes[i + 1] = 0x09;   // nop
        }
        bytes[0x11] = 0x0B;        // rts
        bytes[0x13] = 0x09;        // nop, in its delay slot
        var path = Path.Combine(dir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static GhidraServerOptions RequireServer() => TestEngine.Real();

    private static object? Field(object value, string name) =>
        value.GetType().GetProperty(name)?.GetValue(value);

    /// <summary>One program open through the real tools, over temp folders of its own.</summary>
    private sealed class Run : IAsyncDisposable
    {
        public required string Root { get; init; }
        public required string Image { get; init; }
        public required MarkupJournal Journal { get; init; }
        public required SessionManager Sessions { get; init; }
        public required string Id { get; init; }
        public required string Sha { get; init; }

        public ProgramSession Session => Sessions.OpenSessions().Single(s => s.ProgramId == Id);

        /// <summary>End the program's JVM from outside, with no warning to anything in this process.</summary>
        public void KillJvm() => Session.Server!.Kill();

        public static async Task<Run> OpenAsync(
            string prefix, bool writable, int maxOpen = 2, TimeSpan? callLimit = null, IReadOnlyList<string>? jvmArgs = null, (byte[] Bytes, string Base)? placed = null)
        {
            var server = RequireServer();
            var ct = TestContext.Current.CancellationToken;
            var root = Directory.CreateTempSubdirectory(prefix).FullName;
            // A launch folder of the run's own, not the user's: the folder of a JVM that crashed stays where it is made, with its report.
            var options = new GhidraServerOptions
            {
                ArgFile = server.ArgFile,
                GhidraInstallDir = server.GhidraInstallDir,
                LaunchDirectory = Path.Combine(root, "launch"),
                CallLimit = callLimit,
                JvmArgs = jvmArgs,
            };
            var image = WriteImage(root, "image.bin");
            if (placed is not null)
            {
                await File.WriteAllBytesAsync(image, placed.Value.Bytes, ct);
            }
            var journal = new MarkupJournal(Path.Combine(root, "journal"));
            var sessions = ToolBench.NewSessions(
                options, new PersistStore(Path.Combine(root, "store")), journal, maxOpen: maxOpen);
            var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable, Sh2, placed?.Base ?? Base, ct: ct);
            return new Run
            {
                Root = root,
                Image = image,
                Journal = journal,
                Sessions = sessions,
                Id = (string)Field(opened, "program_id")!,
                Sha = (string)Field(opened, "sha")!,
            };
        }

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
        }
    }

    [Fact]
    public async Task A_script_on_a_read_only_program_does_not_pin_its_JVM()
    {
        // It cannot be saved, so a dirty flag there can never clear: the JVM stayed for good and the pool
        // answered every later open with "all slots hold unsaved changes", for changes nobody could keep.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_readonly_", writable: false, maxOpen: 1);

        await ScriptTools.RunScript(run.Sessions, run.Journal, run.Id, inlineText: "println(\"looked\");", ct: ct);

        var second = WriteImage(run.Root, "second.bin", fill: 0x11);
        var other = await ProgramTools.OpenProgram(run.Sessions, run.Journal, second, languageId: Sh2, baseAddress: Base, ct: ct);
        Assert.NotEqual(run.Id, Field(other, "program_id"));
        Assert.DoesNotContain(run.Sessions.OpenSessions(), s => s.IsDirty);
    }

    [Fact]
    public async Task A_script_on_a_read_only_program_runs_and_is_told_its_changes_will_not_be_saved()
    {
        // The change reads back and the reply looked like any other, so a caller took it for kept. It goes with the
        // JVM, on an eviction or a close, and nothing said so.
        var ct = TestContext.Current.CancellationToken;
        const string Script = "createLabel(toAddr(0x1000), \"kept_nowhere\", true); println(getSymbolAt(toAddr(0x1000)).getName());";
        await using var readOnly = await Run.OpenAsync("ghs_loss_readonly_told_", writable: false);
        await using var writable = await Run.OpenAsync("ghs_loss_writable_told_", writable: true);

        var onReadOnly = await ScriptTools.RunScript(readOnly.Sessions, readOnly.Journal, readOnly.Id, inlineText: Script, ct: ct);
        var onWritable = await ScriptTools.RunScript(writable.Sessions, writable.Journal, writable.Id, inlineText: Script, ct: ct);

        Assert.Contains("kept_nowhere", (string)Field(onReadOnly, "stdout")!, StringComparison.Ordinal);
        Assert.Equal(false, Field(onReadOnly, "writable"));
        Assert.Contains("will not be saved", (string?)Field(onReadOnly, "notice") ?? "", StringComparison.Ordinal);
        Assert.Equal(true, Field(onWritable, "writable"));
        Assert.Null(Field(onWritable, "notice"));
    }

    [Fact]
    public async Task A_script_that_throws_after_a_change_on_a_read_only_program_is_told_its_changes_will_not_be_saved()
    {
        // The change stays in the program after the throw, and the failure said nothing more than the throw.
        var ct = TestContext.Current.CancellationToken;
        const string Script = "createLabel(toAddr(0x1000), \"kept_nowhere\", true); throw new RuntimeException(\"after the change\");";
        await using var readOnly = await Run.OpenAsync("ghs_loss_readonly_threw_", writable: false);
        await using var writable = await Run.OpenAsync("ghs_loss_writable_threw_", writable: true);

        var onReadOnly = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ScriptTools.RunScript(readOnly.Sessions, readOnly.Journal, readOnly.Id, inlineText: Script, ct: ct));
        var onWritable = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ScriptTools.RunScript(writable.Sessions, writable.Journal, writable.Id, inlineText: Script, ct: ct));
        var after = await ScriptTools.RunScript(
            readOnly.Sessions, readOnly.Journal, readOnly.Id, inlineText: "println(getSymbolAt(toAddr(0x1000)).getName());", ct: ct);

        Assert.Contains("after the change", onReadOnly.Message, StringComparison.Ordinal);
        Assert.Contains("will not be saved", onReadOnly.Message, StringComparison.Ordinal);
        Assert.Contains("kept_nowhere", (string)Field(after, "stdout")!, StringComparison.Ordinal);
        Assert.DoesNotContain("will not be saved", onWritable.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_its_caller_left_on_a_read_only_program_is_ended_by_nothing_short_of_force()
    {
        // A read-only program has no unsaved mark to keep it, so with its caller gone it reads as idle, and an
        // eviction would end a long export with no line to say so.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_readonly_running_", writable: false, maxOpen: 1);
        var started = Path.Combine(run.Root, "started").Replace('\\', '/');
        var release = Path.Combine(run.Root, "release").Replace('\\', '/');
        var finished = Path.Combine(run.Root, "finished").Replace('\\', '/');

        using var leaving = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var script = ScriptTools.RunScript(
            run.Sessions, run.Journal, run.Id,
            inlineText:
                $"new java.io.File(\"{started}\").createNewFile();" +
                $"while (!new java.io.File(\"{release}\").exists()) Thread.sleep(50);" +
                $"new java.io.File(\"{finished}\").createNewFile();",
            ct: leaving.Token);
        await WaitForFileAsync(started, ct);
        await leaving.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => script);

        var second = WriteImage(run.Root, "second.bin", fill: 0x11);
        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ProgramTools.OpenProgram(run.Sessions, run.Journal, second, languageId: Sh2, baseAddress: Base, ct: ct));
        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Image, writable: true, ct: ct));
        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => ProgramTools.CloseProgram(run.Sessions, run.Id, ct: ct));

        await File.WriteAllTextAsync(release, "", ct);
        await WaitForFileAsync(finished, ct);
    }

    private static async Task WaitForFileAsync(string path, CancellationToken ct)
    {
        while (!File.Exists(path))
        {
            await Task.Delay(20, ct);
        }
    }

    [Fact]
    public async Task A_save_after_a_crash_does_not_answer_saved_over_the_clean_reopen()
    {
        // The resume cleared the mark and saved the reopened program, so the caller read "saved" about
        // edits that were already gone, and was never told otherwise.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_crash_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", "gone with its JVM", "Plate", ct);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1002", "and so is this", "Plate", ct);
        run.KillJvm();

        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => AnnotationTools.SaveProgram(run.Sessions, run.Journal, run.Id, ct));
        Assert.Equal(2, run.Session.LastDeath!.EditsHeld);

        // Said once. The call after it is an ordinary one, on a program holding what the last save held.
        Assert.Equal("saved", await AnnotationTools.SaveProgram(run.Sessions, run.Journal, run.Id, ct));
        using var lease = await run.Sessions.LeaseAsync(run.Id, ct);
        Assert.True(string.IsNullOrEmpty((await lease.Session.Client.GetCommentsAsync("1000", ct)).Plate));

        // A reply is gone once read, and the journal is where this stays for whoever asks why.
        var kinds = (await run.Journal.ReadAsync(run.Sha, ct)).Select(l => l.Kind).ToList();
        Assert.Equal(kinds.IndexOf("jvm_death") + 1, kinds.LastIndexOf("writable_open"));
    }

    // A stub that only jumps away becomes a thunk, whose name Ghidra computes from its target and stores nowhere. The
    // replay after a kill wrote that name again to make it the caller's, was refused, and ended there: the edits the kill
    // took, which the verb is there to bring back, stayed lost behind a line that asked for nothing (D261).
    [Fact]
    public async Task A_replay_after_a_killed_JVM_passes_the_name_Ghidra_gave_a_stub_and_brings_the_lost_edits_back()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_stub_", writable: true, placed: (Sh2Image.FingerprintCases(), Sh2Image.Base));
        var (sessions, journal, id) = (run.Sessions, run.Journal, run.Id);
        var stub = await AnnotationTools.DefineFunction(sessions, journal, id, "0x2030", ct: ct);
        Assert.Equal("thunk_FUN_00002040", Field(stub, "name"));
        await AnnotationTools.SaveProgram(sessions, journal, id, ct);
        await AnnotationTools.Rename(sessions, journal, id, "0x2040", "jumped_to", ct);
        await AnnotationTools.Comment(sessions, journal, id, "0x2008", "lost with its JVM", "Plate", ct);
        await AnnotationTools.Bookmark(sessions, journal, id, "0x2010", "lost too", "check", ct);
        await AnnotationTools.SetType(sessions, journal, id, "0x2080", "dword", ct);
        run.KillJvm();
        var reopened = await ProgramTools.OpenProgram(sessions, journal, run.Image, writable: true, ct: ct);
        Assert.Equal(4, Field(Field(reopened, "jvm_death")!, "edits_lost"));

        var brought = await AnnotationTools.ReplayMarkup(sessions, journal, id, dryRun: false, ct: ct);

        Assert.Equal("applied bookmark 1, comment 1, rename 1, set_type 1; existing define_function 2", ToolReply.Replayed(brought));
        await AnnotationTools.SaveProgram(sessions, journal, id, ct);
        foreach (var (dryRun, onConflict) in new[] { (true, "keep_journal"), (false, "keep_journal"), (true, "keep_program"), (false, "keep_program") })
        {
            var again = await AnnotationTools.ReplayMarkup(sessions, journal, id, dryRun, onConflict, ct: ct);
            Assert.Equal("existing bookmark 1, comment 1, define_function 2, rename 1, set_type 1", ToolReply.Replayed(again));
        }
        using var lease = await sessions.LeaseAsync(id, ct);
        var named = (await lease.Session.Client.GetSymbolsAtAsync("0x2030", ct)).Single(symbol => symbol.IsPrimary);
        Assert.Equal(("jumped_to", "DEFAULT"), (named.Name, named.Source));
        Assert.Equal("lost with its JVM", (await lease.Session.Client.GetCommentsAsync("0x2008", ct)).Plate);
    }

    [Fact]
    public async Task A_JVM_killed_with_a_save_on_its_way_does_not_call_its_edits_gone()
    {
        // The save may have landed: killed a few ms after it, the edits read back, beside a reply saying none
        // of them is in the project and a lost count that never went away.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_save_in_flight_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", "may be in the project", "Plate", ct);

        // Held from outside the tools, as a long read holds it, so the save is sent and cannot finish.
        var holder = "Hold" + Guid.NewGuid().ToString("N");
        var script = Path.Combine(run.Root, holder + ".java");
        var held = Path.Combine(run.Root, "held").Replace('\\', '/');
        await File.WriteAllTextAsync(
            script,
            "import ghidra.app.script.GhidraScript;\n" +
            $"public class {holder} extends GhidraScript {{\n" +
            $"    @Override public void run() throws Exception {{ new java.io.File(\"{held}\").createNewFile(); Thread.sleep(120000); }}\n" +
            "}\n",
            ct);
        var holding = run.Session.Client.RunScriptAsync(script, ct: ct);
        await WaitForFileAsync(held, ct);

        var save = AnnotationTools.SaveProgram(run.Sessions, run.Journal, run.Id, ct);
        await Task.Delay(1000, ct);   // long enough to have been sent, if sending is what it does
        run.KillJvm();
        await Assert.ThrowsAnyAsync<GhidraException>(() => holding);
        await Assert.ThrowsAnyAsync<GhidraException>(() => save);

        var reopened = await ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Image, writable: true, ct: ct);

        var death = Field(reopened, "jvm_death")!;
        Assert.Null(Field(death, "edits_lost"));
        Assert.Equal(1, Field(death, "edits_unknown"));
        var prior = Field(reopened, "prior_markup")!;
        Assert.Null(Field(prior, "lost"));
        Assert.Equal(1, Field(prior, "save_unknown"));
    }

    [Fact]
    public async Task A_save_that_waited_out_its_JVM_dying_leaves_no_line_to_make_the_loss_read_unknown()
    {
        // It wrote save_attempt after the JVM was gone, so prior_markup said save_unknown of an edit every reply
        // and last_jvm_death called lost, and the journal under-claimed for good.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_save_behind_death_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", "goes with the JVM", "Plate", ct);

        // The turn held from here stands for the call the JVM dies under: the save waits on it, and gets it once the JVM is gone.
        Task<string> save;
        using (var lease = await run.Sessions.LeaseAsync(run.Id, ct))
        using (await lease.TakeWriteTurnAsync(ct))
        {
            save = AnnotationTools.SaveProgram(run.Sessions, run.Journal, run.Id, ct);
            while (Volatile.Read(ref lease.Session.CallsGivingWayToForce) < 2)
            {
                await Task.Delay(5, ct);
            }
            run.KillJvm();
            while (!lease.Session.Server!.HasExited)
            {
                await Task.Delay(10, ct);
            }
        }
        await Assert.ThrowsAnyAsync<GhidraException>(() => save);

        Assert.DoesNotContain(await run.Journal.ReadAsync(run.Sha, ct), line => line.Kind == "save_attempt");
        var reopened = await ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Image, writable: true, ct: ct);
        Assert.Equal(1, Field(Field(reopened, "jvm_death")!, "edits_lost"));
        var prior = Field(reopened, "prior_markup")!;
        Assert.Equal(1, Field(prior, "lost"));
        Assert.Null(Field(prior, "save_unknown"));
    }

    [Fact]
    public async Task A_crash_with_nothing_unsaved_costs_the_next_call_nothing()
    {
        // Failing a read to report a loss of nothing would teach a caller to retry past the report.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_clean_", writable: true);
        run.KillJvm();

        await ProgramTools.MemoryMap(run.Sessions, run.Id, ct);

        Assert.Equal(1, run.Session.JvmDeaths);
    }

    [Fact]
    public async Task A_dead_JVM_is_not_listed_as_resident_or_as_holding_changes()
    {
        // Both were read off fields nothing had updated yet. "unsaved_changes" on a corpse sends the caller
        // to save something that no longer exists, and the journal's note tells it to trust that field.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_listed_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", "gone with its JVM", "Plate", ct);
        run.KillJvm();

        var row = Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(run.Sessions));

        Assert.Equal(false, Field(row, "resident"));
        Assert.Equal(false, Field(row, "unsaved_changes"));
    }

    [Fact]
    public async Task A_dead_JVM_holds_no_slot()
    {
        // It takes no memory and can never be saved, yet it counted as resident and could not be evicted,
        // so every open was told that all slots hold unsaved changes.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_slot_", writable: true, maxOpen: 1);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", "gone with its JVM", "Plate", ct);
        run.KillJvm();

        var second = WriteImage(run.Root, "second.bin", fill: 0x11);
        await ProgramTools.OpenProgram(run.Sessions, run.Journal, second, languageId: Sh2, baseAddress: Base, ct: ct);
    }

    [Fact]
    public async Task An_open_after_a_crash_says_what_went_and_spares_the_next_call()
    {
        // An open resumes the program without a lease, so it is the first to know, and a caller recovering by
        // reopening would otherwise learn of the loss from whatever it happened to call next.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_open_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", "gone with its JVM", "Plate", ct);
        run.KillJvm();

        var reopened = await ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Image, writable: true, ct: ct);

        Assert.Equal(1, Field(Field(reopened, "jvm_death")!, "edits_lost"));
        await AnnotationTools.SaveProgram(run.Sessions, run.Journal, run.Id, ct);
    }

    [Fact]
    public async Task A_close_after_a_crash_says_what_went_rather_than_asking_for_a_save()
    {
        // The refusal sent the caller to save edits that were gone, which then answered "saved".
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_close_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", "gone with its JVM", "Plate", ct);
        run.KillJvm();

        Assert.NotEqual("closed", await ProgramTools.CloseProgram(run.Sessions, run.Id, ct: ct));

        Assert.Empty(run.Sessions.OpenSessions());
    }

    // A JVM that died between calls left its crash report in its own folder, and only a death under a call named it: the
    // next call, the open and the close said how it died with no word of the report, which the JVM's last output names by a
    // path relative to where it ran, and list_programs kept none.
    [Theory]
    [InlineData("the next call")]
    [InlineData("an open")]
    [InlineData("a close")]
    public async Task A_death_between_calls_names_the_crash_report_the_JVM_left_by_its_full_path(string toldBy)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_report_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", "gone with its JVM", "Plate", ct);
        // Where a crash writes its report; the kill stands in for the crash, which the test after this one makes real.
        var report = Path.Combine(run.Session.Server!.OwnFolder!, "hs_err_pid1.log");
        await File.WriteAllTextAsync(report, "", ct);
        run.KillJvm();
        var told = $"Its crash report is kept at {report}.";

        if (toldBy == "a close")
        {
            Assert.Contains(told, await ProgramTools.CloseProgram(run.Sessions, run.Id, ct: ct), StringComparison.Ordinal);
            return;
        }
        if (toldBy == "an open")
        {
            var reopened = await ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Image, writable: true, ct: ct);
            Assert.Equal(report, Field(Field(reopened, "jvm_death")!, "crash_report"));
        }
        else
        {
            var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => ProgramTools.MemoryMap(run.Sessions, run.Id, ct));
            Assert.Contains(told, refused.Message, StringComparison.Ordinal);
        }
        var row = Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(run.Sessions));
        Assert.Equal(report, Field(Field(row, "last_jvm_death")!, "crash_report"));
    }

    // The positive control of the one above: a real crash, a fatal error at an exception a thread of a script throws after
    // the script has answered, so the JVM dies between calls and writes its report where it runs.
    [Fact]
    public async Task A_JVM_that_crashes_between_calls_is_named_by_its_report_on_the_next_call()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync(
            "ghs_loss_crash_", writable: true,
            jvmArgs: ["-XX:+UnlockDiagnosticVMOptions", "-XX:AbortVMOnException=GhsCrashLater", "-XX:-CreateCoredumpOnCrash"]);
        var server = run.Session.Server!;
        var script = Path.Combine(run.Root, "CrashLater.java");
        await File.WriteAllTextAsync(script, """
            import ghidra.app.script.GhidraScript;

            public class CrashLater extends GhidraScript {
                static class GhsCrashLater extends RuntimeException {
                }

                @Override protected void run() throws Exception {
                    new Thread(() -> {
                        try { Thread.sleep(3000); } catch (InterruptedException e) { }
                        throw new GhsCrashLater();
                    }).start();
                }
            }
            """, ct);
        await ScriptTools.RunScript(run.Sessions, run.Journal, run.Id, scriptPath: script, ct: ct);
        var gone = Stopwatch.StartNew();
        while (!server.HasExited && gone.Elapsed < TimeSpan.FromSeconds(60))
        {
            await Task.Delay(100, ct);
        }
        Assert.True(server.HasExited, "the JVM did not crash");

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => ProgramTools.MemoryMap(run.Sessions, run.Id, ct));

        var report = Path.Combine(server.OwnFolder!, $"hs_err_pid{server.ProcessId.ToString(CultureInfo.InvariantCulture)}.log");
        Assert.Contains($"Its crash report is kept at {report}.", refused.Message, StringComparison.Ordinal);
        Assert.Contains("GhsCrashLater", await File.ReadAllTextAsync(report, ct), StringComparison.Ordinal);
        Assert.Equal(report, server.CrashReport);
    }

    [Fact]
    public async Task A_script_and_a_call_behind_it_are_not_killed_for_taking_long()
    {
        // A script may rightly run for hours, and a read sent behind one waits on the engine lock. A kill over
        // either would cost the script's work and everything unsaved, with nothing wrong.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_longscript_", writable: true, callLimit: TimeSpan.FromSeconds(3));
        var started = Path.Combine(run.Root, "started");

        var script = ScriptTools.RunScript(
            run.Sessions, run.Journal, run.Id,
            inlineText: $"new java.io.File(\"{started.Replace('\\', '/')}\").createNewFile(); Thread.sleep(8000);",
            ct: ct);
        while (!File.Exists(started))
        {
            await Task.Delay(20, ct);
        }
        var behind = ProgramTools.MemoryMap(run.Sessions, run.Id, ct);
        await script;
        await behind;

        Assert.Equal(0, run.Session.JvmDeaths);
    }

    [Fact]
    public async Task A_read_a_script_overtook_is_not_killed_for_how_long_the_script_takes()
    {
        // The engine's lock promises no order, so a read sent just before a script can stand first in line behind it. The
        // script comes through a second client here, which gives the race's outcome with no race in it.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_overtaken_", writable: true, callLimit: TimeSpan.FromSeconds(3));
        var started = Path.Combine(run.Root, "started").Replace('\\', '/');
        var release = Path.Combine(run.Root, "release").Replace('\\', '/');
        var holder = await WriteScriptAsync(
            run.Root,
            $"new java.io.File(\"{started}\").createNewFile(); while (!new java.io.File(\"{release}\").exists()) {{ Thread.sleep(50); }}",
            ct);
        var quick = await WriteScriptAsync(run.Root, "", ct);
        var server = run.Session.Server!;
        await using var otherClient = GhidraClient.Connect($"http://127.0.0.1:{server.Port}");

        var winner = otherClient.RunScriptAsync(holder, ct: ct);
        await WaitForFileAsync(started, ct);
        Assert.True((await server.Client.PingAsync(ct)).ScriptRunning);
        var overtaken = server.Client.ListMemoryBlocksAsync(ct);
        var behind = server.Client.RunScriptAsync(quick, ct: ct);
        await Task.Delay(TimeSpan.FromSeconds(8), ct);
        Assert.Null(server.KilledFor);

        await File.WriteAllTextAsync(release, "", ct);
        await winner;
        await overtaken;
        await behind;
        Assert.False((await server.Client.PingAsync(ct)).ScriptRunning);
    }

    private static async Task<string> WriteScriptAsync(string dir, string body, CancellationToken ct)
    {
        var name = "Script" + Guid.NewGuid().ToString("N");
        var path = Path.Combine(dir, name + ".java");
        await File.WriteAllTextAsync(
            path,
            $"import ghidra.app.script.GhidraScript;\npublic class {name} extends GhidraScript {{\n    @Override public void run() throws Exception {{ {body} }}\n}}\n",
            ct);
        return path;
    }

    [Fact]
    public async Task An_import_whose_JVM_runs_out_of_memory_is_not_told_the_binary_has_no_header()
    {
        // Any failure of an import read as a headerless binary, so a caller short of heap went looking for a
        // processor to name. The heap here is too small for Ghidra to start in, which a real one reaches later.
        var options = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_loss_oom_").FullName;
        var image = WriteImage(root, "image.bin");
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = ToolBench.NewSessions(
            new GhidraServerOptions { ArgFile = options.ArgFile, GhidraInstallDir = options.GhidraInstallDir, JvmMaxHeapMb = 20 }, new PersistStore(Path.Combine(root, "store")), journal, maxOpen: 1);

        var died = await Assert.ThrowsAsync<GhidraServerDiedException>(() => ProgramTools.OpenProgram(sessions, journal, image, ct: ct));

        Assert.Contains("OutOfMemoryError", died.LastOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_failed_language_fetch_is_not_the_answer_for_the_rest_of_the_process()
    {
        // The failed task itself was the cache, so one missing file at the first call meant list_languages
        // failed until the server restarted, however long ago the cause had gone.
        var options = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_loss_languages_").FullName;
        var argFile = Path.Combine(root, "server.args");
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = ToolBench.NewSessions(
            new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = options.GhidraInstallDir }, new PersistStore(Path.Combine(root, "store")), journal, maxOpen: 1);

        // A start that fails on a server a flag names says what to point the flag at, around the client's own failure.
        var failed = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => sessions.LanguagesAsync(ct));
        Assert.IsType<FileNotFoundException>(failed.InnerException);

        File.Copy(options.ArgFile!, argFile);
        Assert.Contains(await sessions.LanguagesAsync(ct), l => l.Id == Sh2);
    }

    [Fact]
    public async Task A_caller_leaving_the_first_language_fetch_costs_nobody_else_the_answer()
    {
        // The fetch ran on the first caller's token and every later caller waited on that one task, so a
        // host timing out the first call canceled every call there would ever be.
        var options = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_loss_languages_left_").FullName;
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = ToolBench.NewSessions(
            options, new PersistStore(Path.Combine(root, "store")), journal, maxOpen: 1);

        using var leaving = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var first = sessions.LanguagesAsync(leaving.Token);
        var second = sessions.LanguagesAsync(ct);
        await leaving.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        Assert.Contains(await second, l => l.Id == Sh2);
    }

    [Fact]
    public async Task A_damaged_project_with_saved_markup_is_set_aside_and_every_open_says_where()
    {
        // A re-import over it reads as a fresh start, and the one copy of what was saved goes unmentioned.
        // Damaged by removing the markers: a project Ghidra itself can still open, which is what proves
        // that what was set aside is the saved work.
        var ct = TestContext.Current.CancellationToken;
        const string Saved = "saved before the damage";
        await using var run = await Run.OpenAsync("ghs_loss_quarantine_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", Saved, "Plate", ct);
        await AnnotationTools.SaveProgram(run.Sessions, run.Journal, run.Id, ct);
        await ProgramTools.CloseProgram(run.Sessions, run.Id, ct: ct);
        var entry = run.Sessions.Store.DirectoryFor(run.Sha);
        File.Delete(Path.Combine(entry, ".program"));
        File.Delete(Path.Combine(entry, ".import"));

        var reopened = await ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);

        Assert.NotNull(Field(reopened, "import"));
        var prior = Field(reopened, "prior_markup")!;
        var aside = (string)Field(Assert.Single((IEnumerable<object>)Field(prior, "quarantined")!), "path")!;
        var kinds = (await run.Journal.ReadAsync(run.Sha, ct)).Select(l => l.Kind).ToList();
        Assert.Equal(kinds.IndexOf("quarantine") + 1, kinds.LastIndexOf("import"));

        var options = RequireServer();
        await using (var server = await GhidraServer.StartAsync(options, ct))
        {
            await server.Client.OpenProgramAsync("image.bin", projectPath: Path.Combine(aside, "prog.gpr"), ct: ct);
            Assert.Equal(Saved, (await server.Client.GetCommentsAsync("1000", ct)).Plate);
        }

        // It stays said until someone deals with it, because the agent that hears it first may not be the
        // one who decides. Taking the folder away is how that is done.
        var again = Field(await ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Image, writable: true, ct: ct), "prior_markup")!;
        Assert.NotNull(Field(again, "quarantined"));
        Directory.Delete(aside, recursive: true);
        Assert.Null(Field(Field(await ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Image, writable: true, ct: ct), "prior_markup")!, "quarantined"));
    }

    [Fact]
    public async Task An_open_that_fails_after_a_project_was_set_aside_says_where_it_is()
    {
        // A caller with no program_id has no other way to learn of it, and "is not cached" reads as if nothing
        // had ever been saved. So does the next open of the same sha, which has nothing left to move.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_quarantine_failed_", writable: true);
        await AnnotationTools.SaveProgram(run.Sessions, run.Journal, run.Id, ct);
        await ProgramTools.CloseProgram(run.Sessions, run.Id, ct: ct);
        File.Delete(Path.Combine(run.Sessions.Store.DirectoryFor(run.Sha), ".program"));
        File.Delete(Path.Combine(run.Sessions.Store.DirectoryFor(run.Sha), ".import"));
        // With no binary to import again from, as an entry stored before the store kept one has: with it the open imports.
        Directory.Delete(Path.Combine(run.Root, "store", PersistStore.BinariesFolder), recursive: true);

        for (var open = 0; open < 2; open++)
        {
            var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
                () => ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Sha, writable: true, ct: ct));

            var aside = Assert.Single(Directory.GetDirectories(Path.Combine(run.Root, "store", "quarantine")));
            Assert.Contains(aside, refused.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task An_entry_whose_name_marker_went_opens_by_the_binarys_hash_and_gets_its_marker_back()
    {
        // The program in the project records the binary's hash (D115). Taken for damage, a lost marker set the whole
        // analysis aside, and what was saved in it with it, while every open said quarantined.
        var ct = TestContext.Current.CancellationToken;
        const string Saved = "saved before the marker went";
        await using var run = await Run.OpenAsync("ghs_loss_no_name_", writable: true);
        await AnnotationTools.Comment(run.Sessions, run.Journal, run.Id, "1000", Saved, "Plate", ct);
        await AnnotationTools.SaveProgram(run.Sessions, run.Journal, run.Id, ct);
        await ProgramTools.CloseProgram(run.Sessions, run.Id, ct: ct);
        var marker = Path.Combine(run.Sessions.Store.DirectoryFor(run.Sha), ".program");
        File.Delete(marker);

        var reopened = await ProgramTools.OpenProgram(run.Sessions, run.Journal, run.Sha, writable: true, ct: ct);

        Assert.Null(Field(reopened, "import"));
        Assert.Null(Field(Field(reopened, "prior_markup")!, "quarantined"));
        Assert.False(Directory.Exists(Path.Combine(run.Root, "store", "quarantine")));
        // Written back, for a server that reads the marker alone.
        Assert.Equal("image.bin", File.ReadAllText(marker));
        using var lease = await run.Sessions.LeaseAsync((string)Field(reopened, "program_id")!, ct);
        Assert.Equal(Saved, (await lease.Session.Client.GetCommentsAsync("1000", ct)).Plate);
    }

    [Fact]
    public async Task A_blind_import_that_failed_is_cleared_without_a_word()
    {
        // It is how every headerless binary starts. Reported as a damaged project, each corrected open would
        // tell its caller to go and look for saved markup that was never there.
        var options = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_loss_blind_").FullName;
        var image = WriteImage(root, "image.bin");
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = ToolBench.NewSessions(
            options, new PersistStore(Path.Combine(root, "store")), journal, maxOpen: 1);

        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => ProgramTools.OpenProgram(sessions, journal, image, ct: ct));
        var opened = await ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, ct: ct);

        Assert.Null(Field(opened, "prior_markup"));
        Assert.False(Directory.Exists(Path.Combine(root, "store", "quarantine")));
    }
}
