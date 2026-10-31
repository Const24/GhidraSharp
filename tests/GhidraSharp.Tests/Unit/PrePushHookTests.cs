namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>The real hook under a real <c>git push</c> into a throwaway bare repository.</summary>
public sealed class PrePushHookTests
{
    private const string Term = "Xylophone";

    private sealed class Sandbox : IDisposable
    {
        private readonly string _root = Directory.CreateTempSubdirectory("ghs_hook_").FullName;
        private readonly Dictionary<string, string?> _environment;

        public string Clone => Path.Combine(_root, "clone");
        public string Remote => Path.Combine(_root, "remote.git");
        public string TermsFile => Path.Combine(_root, "terms.txt");

        private Sandbox()
        {
            // The machine's own git config must not decide what these tests see.
            var noConfig = Path.Combine(_root, "no-config");
            File.WriteAllText(noConfig, "");
            _environment = new Dictionary<string, string?>
            {
                ["GIT_CONFIG_NOSYSTEM"] = "1",
                ["GIT_CONFIG_GLOBAL"] = noConfig,
                ["GIT_AUTHOR_NAME"] = "tester",
                ["GIT_AUTHOR_EMAIL"] = "tester@example.invalid",
                ["GIT_COMMITTER_NAME"] = "tester",
                ["GIT_COMMITTER_EMAIL"] = "tester@example.invalid",
            };
        }

        /// <summary>A clone with the hook installed the documented way and <see cref="Term"/> listed.</summary>
        public static async Task<Sandbox> CreateAsync()
        {
            Prerequisite.Require(CommandLine.IsAvailable("git"), "git is not on PATH");
            Prerequisite.Require(RepoLayout.Root is not null, "not run from the repo");

            var box = new Sandbox();
            await box.GitInAsync(box._root, "init", "--quiet", "--bare", "--initial-branch=main", box.Remote);
            await box.GitInAsync(box._root, "clone", "--quiet", box.Remote, box.Clone);
            await box.GitAsync("checkout", "--quiet", "-b", "main");

            var hooks = (await box.GitAsync("rev-parse", "--git-common-dir")).Trim();
            File.Copy(
                Path.Combine(RepoLayout.Root!, "scripts", "pre-push"),
                Path.Combine(box.Clone, hooks, "hooks", "pre-push"));

            await File.WriteAllTextAsync(box.TermsFile, $"# one pattern per line\n{Term}\n", TestContext.Current.CancellationToken);
            await box.GitAsync("config", "ghidrasharp.downstreamTermsFile", box.TermsFile);
            return box;
        }

        public void Dispose()
        {
            // git marks its objects read-only, which Directory.Delete refuses on Windows.
            foreach (var file in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(file, FileAttributes.Normal);
            }
            Directory.Delete(_root, recursive: true);
        }

        private async Task<string> GitInAsync(string where, params string[] args)
        {
            var (exit, output) = await CommandLine.RunAsync("git", args, where, _environment);
            Assert.True(exit == 0, $"git {string.Join(' ', args)} exited {exit}: {output}");
            return output;
        }

        public Task<string> GitAsync(params string[] args) => GitInAsync(Clone, args);

        public Task<(int ExitCode, string Output)> TryGitAsync(params string[] args) =>
            CommandLine.RunAsync("git", args, Clone, _environment);

        public Task<(int ExitCode, string Output)> PushAsync(params string[] args) => TryGitAsync(["push", .. args]);

        public Task<(int ExitCode, string Output)> TryGitWithVariableAsync(string name, string value, params string[] args) =>
            CommandLine.RunAsync("git", args, Clone, new Dictionary<string, string?>(_environment) { [name] = value });

        public async Task<string> CommitAsync(string path, string content, string message = "a change")
        {
            var full = Path.Combine(Clone, path);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            await File.WriteAllTextAsync(full, content, TestContext.Current.CancellationToken);
            await GitAsync("add", "-A");
            await GitAsync("commit", "--quiet", "-m", message);
            return (await GitAsync("rev-parse", "--short", "HEAD")).Trim();
        }

        /// <summary>Puts this history on the remote without the hook: what is already public.</summary>
        public async Task PublishAsync(string branch = "main")
        {
            var (exit, output) = await PushAsync("--no-verify", "origin", branch);
            Assert.True(exit == 0, output);
        }

        public async Task AdvanceRemoteFromAnotherCloneAsync()
        {
            var other = Path.Combine(_root, "other");
            await GitInAsync(_root, "clone", "--quiet", Remote, other);
            await File.WriteAllTextAsync(Path.Combine(other, "theirs.txt"), "theirs\n", TestContext.Current.CancellationToken);
            await GitInAsync(other, "add", "-A");
            await GitInAsync(other, "commit", "--quiet", "-m", "someone else's commit");
            await GitInAsync(other, "push", "--quiet", "origin", "main");
        }

        public async Task MergeConflictingAsync(string branch, string path, string resolution)
        {
            // The conflict is expected: this merge exits non-zero until it is resolved below.
            await TryGitAsync("merge", "--quiet", branch);
            await File.WriteAllTextAsync(Path.Combine(Clone, path), resolution, TestContext.Current.CancellationToken);
            await GitAsync("add", "-A");
            await GitAsync("commit", "--quiet", "-m", "merge");
        }

        /// <summary>Commits a.txt on a new public branch and returns to main; gives the branch's full sha.</summary>
        public async Task<string> PublishedBranchFromMainAsync(string branch, string content)
        {
            await GitAsync("checkout", "--quiet", "-b", branch, "main");
            await CommitAsync("a.txt", content);
            await PublishAsync(branch);
            var tip = (await GitAsync("rev-parse", "HEAD")).Trim();
            await GitAsync("checkout", "--quiet", "main");
            return tip;
        }

        public async Task DeleteOnRemoteAsync(string branch) =>
            await GitInAsync(_root, "--git-dir", Remote, "update-ref", "-d", $"refs/heads/{branch}");

        public async Task<string> CreateEmptyRemoteAsync()
        {
            var path = Path.Combine(_root, "elsewhere.git");
            await GitInAsync(_root, "init", "--quiet", "--bare", "--initial-branch=main", path);
            return path;
        }

        public async Task<string?> RemoteHeadAsync(string branch = "main")
        {
            var (exit, output) = await CommandLine.RunAsync(
                "git", ["--git-dir", Remote, "rev-parse", "--verify", "--quiet", $"refs/heads/{branch}"], _root, _environment);
            return exit == 0 ? output.Trim() : null;
        }
    }

    private static void AssertRefused((int ExitCode, string Output) push, params string[] says)
    {
        Assert.True(push.ExitCode != 0, "the push went through: " + push.Output);
        Assert.Contains("pre-push: refused", push.Output, StringComparison.Ordinal);
        Assert.All(says, s => Assert.Contains(s, push.Output, StringComparison.Ordinal));
    }

    // The hook's own line is the proof it ran: without it a green push says nothing about the check.
    private static void AssertChecked((int ExitCode, string Output) push, int commits)
    {
        Assert.True(push.ExitCode == 0, "the push was refused: " + push.Output);
        Assert.Contains($"pre-push: {commits} commit(s) checked against 1 term(s), no hit.", push.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_clean_push_goes_through_and_says_what_it_checked()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "nothing to see\n");
        await box.CommitAsync("b.txt", "nor here\n");

        AssertChecked(await box.PushAsync("origin", "main"), commits: 2);
        Assert.NotNull(await box.RemoteHeadAsync());
    }

    [Fact]
    public async Task A_commit_adding_a_listed_term_is_refused_and_the_remote_does_not_move()
    {
        using var box = await Sandbox.CreateAsync();
        var sha = await box.CommitAsync("a.txt", $"a mention of {Term} here\n");

        AssertRefused(await box.PushAsync("origin", "main"), sha, $"a mention of {Term} here");
        Assert.Null(await box.RemoteHeadAsync());
    }

    [Fact]
    public async Task A_term_in_the_commit_message_is_refused()
    {
        using var box = await Sandbox.CreateAsync();
        var sha = await box.CommitAsync("a.txt", "clean\n", $"chore: support {Term}");

        AssertRefused(await box.PushAsync("origin", "main"), sha, "message or identity");
    }

    [Theory]
    [InlineData("GIT_AUTHOR_NAME")]
    [InlineData("GIT_AUTHOR_EMAIL")]
    [InlineData("GIT_COMMITTER_NAME")]
    [InlineData("GIT_COMMITTER_EMAIL")]
    public async Task A_term_in_any_field_of_the_commit_identity_is_refused(string field)
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllTextAsync(Path.Combine(box.Clone, "a.txt"), "clean\n", TestContext.Current.CancellationToken);
        await box.GitAsync("add", "-A");
        var (exit, output) = await box.TryGitWithVariableAsync(field, Term, "commit", "--quiet", "-m", "clean");
        Assert.True(exit == 0, output);

        AssertRefused(await box.PushAsync("origin", "main"), "message or identity");
    }

    [Fact]
    public async Task A_term_in_a_file_git_takes_for_binary_is_refused()
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllBytesAsync(
            Path.Combine(box.Clone, "a.dat"),
            [0x00, 0x01, 0x0A, .. System.Text.Encoding.ASCII.GetBytes($"{Term}\n")],
            TestContext.Current.CancellationToken);
        await box.GitAsync("add", "-A");
        await box.GitAsync("commit", "--quiet", "-m", "a change");

        AssertRefused(await box.PushAsync("origin", "main"), Term);
    }

    // What a clone's own git config can do to the patch the hook reads: a colour escape in front of a
    // marker, or a filter that shows some other text in place of the file.
    [Theory]
    [InlineData("color.ui", "always")]
    [InlineData("diff.hide.textconv", "true")]
    public async Task A_clones_diff_config_does_not_hide_an_added_line(string name, string value)
    {
        using var box = await Sandbox.CreateAsync();
        await box.GitAsync("config", name, value);
        await File.WriteAllTextAsync(Path.Combine(box.Clone, ".gitattributes"), "*.txt diff=hide\n", TestContext.Current.CancellationToken);
        await box.CommitAsync("a.txt", $"{Term}\n");

        AssertRefused(await box.PushAsync("origin", "main"), Term);
    }

    [Fact]
    public async Task A_term_in_a_file_name_is_refused()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync($"docs/{Term}.md", "clean\n");

        AssertRefused(await box.PushAsync("origin", "main"), $"docs/{Term}.md");
    }

    [Fact]
    public async Task A_term_in_the_name_of_an_empty_new_file_is_refused()
    {
        // The usual shape of a placeholder, and a patch prints no +++ line for it.
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync($"docs/{Term}/.gitkeep", "");

        AssertRefused(await box.PushAsync("origin", "main"), "file name", $"docs/{Term}/.gitkeep");
    }

    [Fact]
    public async Task A_non_ASCII_term_in_a_file_name_is_refused()
    {
        // A patch prints such a name in octal escapes, which no line of a UTF-8 list matches.
        using var box = await Sandbox.CreateAsync();
        const string cyrillic = "Ксилофон";
        await File.WriteAllTextAsync(box.TermsFile, cyrillic + "\n", TestContext.Current.CancellationToken);
        await box.CommitAsync($"docs/{cyrillic}.md", "clean\n");

        AssertRefused(await box.PushAsync("origin", "main"), "file name");
    }

    [Fact]
    public async Task A_commit_id_is_not_read_as_a_file_name()
    {
        // A short hex term would otherwise refuse a commit by chance, for what its own id spells.
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllTextAsync(box.TermsFile, "^[0-9a-f]{40}$\n", TestContext.Current.CancellationToken);
        await box.CommitAsync("a.txt", "clean\n");

        AssertChecked(await box.PushAsync("origin", "main"), commits: 1);
    }

    [Fact]
    public async Task A_file_renamed_to_a_term_is_refused_although_no_line_changed()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "the same content either way, long enough to count as a rename\n");
        await box.PublishAsync();
        await box.GitAsync("mv", "a.txt", $"{Term}.txt");
        await box.GitAsync("commit", "--quiet", "-m", "a rename");

        AssertRefused(await box.PushAsync("origin", "main"), "file name", $"{Term}.txt");
    }

    [Fact]
    public async Task A_merge_that_renames_a_file_to_a_term_is_refused()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "the same content either way, long enough to count as a rename\n");
        await box.PublishAsync();

        await box.GitAsync("checkout", "--quiet", "-b", "side");
        await box.CommitAsync("side.txt", "side\n");
        await box.GitAsync("checkout", "--quiet", "main");
        await box.CommitAsync("main.txt", "main\n");

        await box.GitAsync("merge", "--quiet", "--no-commit", "side");
        await box.GitAsync("mv", "a.txt", $"{Term}.txt");
        await box.GitAsync("commit", "--quiet", "-m", "a merge that also renames");

        AssertRefused(await box.PushAsync("origin", "main"), "file name", $"{Term}.txt");
    }

    [Fact]
    public async Task An_edit_to_a_file_whose_name_is_already_public_goes_through()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync($"docs/{Term}.md", "clean\n");
        await box.PublishAsync();

        await box.CommitAsync($"docs/{Term}.md", "clean, edited\n");

        AssertChecked(await box.PushAsync("origin", "main"), commits: 1);
    }

    [Fact]
    public async Task Renaming_a_public_file_goes_through_though_its_old_name_and_its_lines_hold_a_term()
    {
        // Cleaning up an old name must stay possible, and a rename adds no line of its own, whatever
        // this clone's config says about detecting one.
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync($"{Term}.txt", $"an old {Term} mention, long enough to count as a rename\n");
        await box.PublishAsync();
        await box.GitAsync("config", "diff.renames", "false");

        await box.GitAsync("mv", $"{Term}.txt", "clean.txt");
        await box.GitAsync("commit", "--quiet", "-m", "a rename");

        AssertChecked(await box.PushAsync("origin", "main"), commits: 1);
    }

    [Fact]
    public async Task A_term_deleted_again_before_the_push_is_still_refused_because_history_carries_it()
    {
        using var box = await Sandbox.CreateAsync();
        var adds = await box.CommitAsync("a.txt", $"{Term}\n");
        await box.CommitAsync("a.txt", "clean now\n");

        AssertRefused(await box.PushAsync("origin", "main"), adds);
        Assert.Null(await box.RemoteHeadAsync());
    }

    [Fact]
    public async Task A_line_already_public_does_not_block_a_later_clean_push()
    {
        // The shape of the first real run: mentions already on the remote are cleaned separately, and
        // until then a hook searching the whole tree would refuse every push, whatever it carried.
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("old.txt", $"line one\nan old {Term} mention\nline three\n");
        await box.PublishAsync();

        await box.CommitAsync("new.txt", "clean\n");
        await box.CommitAsync("old.txt", $"line one, edited\nan old {Term} mention\nline three\n");

        AssertChecked(await box.PushAsync("origin", "main"), commits: 2);
    }

    [Fact]
    public async Task A_new_branch_is_checked_only_for_what_the_remote_lacks()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("old.txt", $"an old {Term} mention\n");
        await box.PublishAsync();

        await box.GitAsync("checkout", "--quiet", "-b", "clean-side");
        await box.CommitAsync("a.txt", "clean\n");
        AssertChecked(await box.PushAsync("origin", "clean-side"), commits: 1);

        await box.GitAsync("checkout", "--quiet", "-b", "dirty-side");
        await box.CommitAsync("b.txt", $"{Term}\n");
        AssertRefused(await box.PushAsync("origin", "dirty-side"), Term);
        Assert.Null(await box.RemoteHeadAsync("dirty-side"));
    }

    [Fact]
    public async Task A_merge_that_resolves_into_a_term_is_refused_though_neither_side_has_it()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "base\n");
        await box.PublishAsync();

        await box.GitAsync("checkout", "--quiet", "-b", "side");
        await box.CommitAsync("a.txt", "side\n");
        await box.GitAsync("checkout", "--quiet", "main");
        await box.CommitAsync("a.txt", "main\n");

        await box.MergeConflictingAsync("side", "a.txt", $"{Term}\n");

        AssertRefused(await box.PushAsync("origin", "main"), Term);
    }

    // A term a merge keeps from one parent is that parent's doing, and is printed in the same hunk as
    // what the merge resolved. Which column stays blank depends on which parent kept it.
    [Theory]
    [InlineData("main", "side")]
    [InlineData("side", "main")]
    public async Task A_merge_keeping_a_public_line_inside_a_conflict_hunk_goes_through(string keeps, string deletes)
    {
        using var box = await Sandbox.CreateAsync();
        var mention = $"an old {Term} mention\n";
        await box.CommitAsync("a.txt", $"first\n{mention}last\n");
        await box.PublishAsync();
        await box.GitAsync("branch", "side");

        await box.GitAsync("checkout", "--quiet", keeps);
        await box.CommitAsync("a.txt", $"first, as {keeps} has it\n{mention}last\n");
        await box.GitAsync("checkout", "--quiet", deletes);
        await box.CommitAsync("a.txt", $"first, as {deletes} has it\nlast\n");

        await box.GitAsync("checkout", "--quiet", "main");
        await box.MergeConflictingAsync("side", "a.txt", $"first, resolved\n{mention}last\n");

        AssertChecked(await box.PushAsync("origin", "main"), commits: 3);
    }

    // Git's octopus strategy refuses a conflict, so this merge is assembled by hand. Each parent is
    // public, and the third one holds the term, which puts it in the column nearest the line.
    [Theory]
    [InlineData($"resolved\nan old {Term} mention\n", false)]
    [InlineData($"resolved\na new {Term} mention\n", true)]
    public async Task An_octopus_merge_counts_a_line_as_new_only_if_all_its_parents_lack_it(string resolution, bool refused)
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "base\n");
        await box.PublishAsync();

        string[] tips =
        [
            await box.PublishedBranchFromMainAsync("first", "the first\n"),
            await box.PublishedBranchFromMainAsync("second", "the second\n"),
            await box.PublishedBranchFromMainAsync("third", $"an old {Term} mention\n"),
        ];
        await File.WriteAllTextAsync(Path.Combine(box.Clone, "a.txt"), resolution, TestContext.Current.CancellationToken);
        await box.GitAsync("add", "-A");
        var tree = (await box.GitAsync("write-tree")).Trim();
        var octopus = (await box.GitAsync(
            "commit-tree", tree, "-p", tips[0], "-p", tips[1], "-p", tips[2], "-m", "an octopus")).Trim();
        await box.GitAsync("update-ref", "refs/heads/main", octopus);

        var push = await box.PushAsync("origin", "main");

        if (refused)
        {
            AssertRefused(push, $"a new {Term} mention");
        }
        else
        {
            AssertChecked(push, commits: 1);
        }
    }

    [Fact]
    public async Task A_remote_that_moved_since_the_last_fetch_refuses_rather_than_guessing_what_it_lacks()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await box.PublishAsync();
        await box.AdvanceRemoteFromAnotherCloneAsync();
        await box.CommitAsync("b.txt", "clean too\n");

        AssertRefused(await box.PushAsync("--force", "origin", "main"), "git fetch");
    }

    [Fact]
    public async Task A_branch_deleted_on_the_remote_and_still_tracked_here_is_read_again()
    {
        // The leak-cleanup shape, where this hook counts most: git fetch does not prune by default, so
        // a tracking ref outlives the branch and would vouch for commits the remote no longer holds.
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await box.PublishAsync();
        await box.GitAsync("checkout", "--quiet", "-b", "leak");
        var leak = await box.CommitAsync("b.txt", $"{Term}\n");
        await box.PublishAsync("leak");
        await box.DeleteOnRemoteAsync("leak");
        await box.GitAsync("fetch", "--quiet", "origin");

        await box.GitAsync("checkout", "--quiet", "main");
        await box.GitAsync("merge", "--quiet", "--ff-only", "leak");

        AssertRefused(await box.PushAsync("origin", "main"), leak);
    }

    [Fact]
    public async Task A_new_remote_url_counts_nothing_as_public()
    {
        using var box = await Sandbox.CreateAsync();
        var old = await box.CommitAsync("a.txt", $"{Term}\n");
        await box.PublishAsync();
        await box.GitAsync("remote", "set-url", "origin", await box.CreateEmptyRemoteAsync());

        AssertRefused(await box.PushAsync("origin", "main"), old);
    }

    [Fact]
    public async Task A_commit_public_only_on_another_remote_branch_is_not_read_again()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await box.PublishAsync();
        await box.GitAsync("checkout", "--quiet", "-b", "other");
        await box.CommitAsync("old.txt", $"an old {Term} mention\n");
        await box.PublishAsync("other");

        await box.GitAsync("checkout", "--quiet", "main");
        await box.GitAsync("merge", "--quiet", "--ff-only", "other");

        AssertChecked(await box.PushAsync("origin", "main"), commits: 0);
    }

    [Fact]
    public async Task A_remote_branch_this_clone_has_not_fetched_costs_a_second_reading_and_no_refusal()
    {
        // Only the unfetched tip vouched for the older commit, and no walk starts from an object this
        // clone lacks. Reading it again is the safe side of not knowing.
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await box.PublishAsync();
        await box.AdvanceRemoteFromAnotherCloneAsync();

        await box.GitAsync("checkout", "--quiet", "-b", "side");
        await box.CommitAsync("b.txt", "clean too\n");

        AssertChecked(await box.PushAsync("origin", "side"), commits: 2);
    }

    [Fact]
    public async Task A_hit_in_a_clone_behind_the_remote_says_to_fetch_and_is_gone_after_the_fetch()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("old.txt", $"an old {Term} mention\n");
        await box.PublishAsync();
        await box.AdvanceRemoteFromAnotherCloneAsync();

        await box.GitAsync("checkout", "--quiet", "-b", "side");
        await box.CommitAsync("b.txt", "clean\n");
        AssertRefused(await box.PushAsync("origin", "side"), "git fetch");

        await box.GitAsync("fetch", "--quiet", "origin");
        AssertChecked(await box.PushAsync("origin", "side"), commits: 1);
    }

    [Fact]
    public async Task A_remote_that_cannot_be_asked_refuses_rather_than_trusting_what_this_clone_remembers()
    {
        // A dead remote stops a real push on its own, so the hook is driven directly here.
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        var head = (await box.GitAsync("rev-parse", "HEAD")).Trim();
        var updates = Path.Combine(box.Clone, "..", "updates.txt");
        await File.WriteAllTextAsync(updates, $"refs/heads/main {head} refs/heads/main {new string('0', 40)}\n", TestContext.Current.CancellationToken);

        var run = await box.TryGitAsync("hook", "run", $"--to-stdin={updates}", "pre-push", "--", "origin", box.Remote + ".gone");

        AssertRefused(run, "cannot ask");
    }

    [Fact]
    public async Task A_listed_term_in_the_branch_name_is_refused()
    {
        using var box = await Sandbox.CreateAsync();
        await box.GitAsync("checkout", "--quiet", "-b", $"support-{Term}");
        await box.CommitAsync("a.txt", "clean\n");

        AssertRefused(await box.PushAsync("origin", $"support-{Term}"), $"the name refs/heads/support-{Term}");
    }

    [Fact]
    public async Task An_annotated_tag_message_is_checked()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await box.PublishAsync();
        await box.GitAsync("tag", "-a", "v1", "-m", $"the {Term} release");

        AssertRefused(await box.PushAsync("origin", "v1"), "tag refs/tags/v1", $"the {Term} release");
    }

    [Fact]
    public async Task Every_tag_in_a_chain_is_read()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await box.PublishAsync();
        await box.GitAsync("tag", "-a", "inner", "-m", $"the {Term} release");
        await box.GitAsync("tag", "-a", "outer", "-m", "clean", "inner");

        AssertRefused(await box.PushAsync("origin", "outer"), $"the {Term} release");
    }

    // A commit walk finds nothing behind these, so a clean report would mean only that it read nothing.
    [Theory]
    [InlineData("HEAD:a.txt", false)]
    [InlineData("HEAD:docs", false)]
    [InlineData("HEAD:docs", true)]
    public async Task A_tag_that_does_not_lead_to_a_commit_refuses_the_push(string target, bool annotated)
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await box.CommitAsync("docs/b.txt", "clean\n");
        await box.PublishAsync();
        await box.GitAsync(annotated ? ["tag", "-a", "v1", "-m", "clean", target] : ["tag", "v1", target]);

        AssertRefused(await box.PushAsync("origin", "v1"), "refs/tags/v1", "not a commit");
    }

    [Fact]
    public async Task Deleting_a_remote_branch_publishes_nothing_and_is_not_refused()
    {
        using var box = await Sandbox.CreateAsync();
        await box.GitAsync("checkout", "--quiet", "-b", "side");
        await box.CommitAsync("a.txt", $"{Term}\n");
        await box.PublishAsync("side");

        AssertChecked(await box.PushAsync("origin", "--delete", "side"), commits: 0);
        Assert.Null(await box.RemoteHeadAsync("side"));
    }

    [Fact]
    public async Task A_dry_run_reports_the_same_way_so_the_release_checklist_can_ask_it()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");

        AssertChecked(await box.PushAsync("--dry-run", "origin", "main"), commits: 1);
        Assert.Null(await box.RemoteHeadAsync());
    }

    [Fact]
    public async Task A_configured_list_that_is_missing_refuses_the_push()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        File.Delete(box.TermsFile);

        AssertRefused(await box.PushAsync("origin", "main"), "there is no such file");
        Assert.Null(await box.RemoteHeadAsync());
    }

    [Theory]
    [InlineData("")]
    [InlineData("# only a comment\n\n   \n")]
    public async Task A_configured_list_with_no_terms_refuses_the_push_because_it_would_measure_nothing(string content)
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await File.WriteAllTextAsync(box.TermsFile, content, TestContext.Current.CancellationToken);

        AssertRefused(await box.PushAsync("origin", "main"), "holds no terms");
    }

    [Fact]
    public async Task A_malformed_pattern_refuses_the_push_instead_of_matching_nothing()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        await File.WriteAllTextAsync(box.TermsFile, "Xylo(\n", TestContext.Current.CancellationToken);

        AssertRefused(await box.PushAsync("origin", "main"), "malformed pattern");
    }

    [Fact]
    public async Task With_no_list_configured_the_push_goes_through_and_says_nothing_was_checked()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", $"{Term}\n");
        await box.GitAsync("config", "--unset", "ghidrasharp.downstreamTermsFile");

        var (exit, output) = await box.PushAsync("origin", "main");

        Assert.True(exit == 0, output);
        Assert.Contains("nothing was checked", output, StringComparison.Ordinal);
    }

    // Windows PowerShell 5's `>` writes the first shape. Each compiles into patterns that cannot match,
    // and the check then reports a clean push against a list that protects nothing.
    [Theory]
    [InlineData("FF FE 58 00 79 00 6C 00 0D 00 0A 00")]
    [InlineData("FE FF 00 58 00 79 00 6C 00 0D 00 0A")]
    [InlineData("58 00 79 00 6C 00 0D 00 0A 00")]
    [InlineData("FF FE 1A 04 41 04")]
    [InlineData("FE FF 04 1A 04 41")]
    public async Task A_list_saved_as_UTF_16_refuses_the_push_instead_of_matching_nothing(string bytes)
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllBytesAsync(box.TermsFile, Convert.FromHexString(bytes.Replace(" ", "", StringComparison.Ordinal)), TestContext.Current.CancellationToken);
        await box.CommitAsync("a.txt", "clean\n");

        AssertRefused(await box.PushAsync("origin", "main"), "UTF-16");
    }

    [Fact]
    public async Task A_list_with_no_final_newline_still_counts_its_last_term()
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllTextAsync(box.TermsFile, Term, TestContext.Current.CancellationToken);
        await box.CommitAsync("a.txt", "clean\n");

        AssertChecked(await box.PushAsync("origin", "main"), commits: 1);
    }

    [Theory]
    [InlineData($"   {Term}\n")]
    [InlineData($"{Term}   \n")]
    [InlineData($"\t{Term}\t\n")]
    public async Task Whitespace_around_a_term_is_not_part_of_it(string list)
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllTextAsync(box.TermsFile, list, TestContext.Current.CancellationToken);
        await box.CommitAsync("a.txt", $"({Term})\n");

        AssertRefused(await box.PushAsync("origin", "main"), Term);
    }

    [Fact]
    public async Task A_comment_after_a_term_leaves_the_term_matching()
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllTextAsync(box.TermsFile, $"{Term}  # the owner asked\n", TestContext.Current.CancellationToken);
        await box.CommitAsync("a.txt", $"{Term}\n");

        AssertRefused(await box.PushAsync("origin", "main"), Term);
    }

    [Fact]
    public async Task A_hash_inside_a_term_is_part_of_the_term()
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllTextAsync(box.TermsFile, "Xylo#phone\n", TestContext.Current.CancellationToken);

        await box.CommitAsync("a.txt", "Xylo alone\n");
        AssertChecked(await box.PushAsync("--dry-run", "origin", "main"), commits: 1);

        await box.CommitAsync("b.txt", "Xylo#phone\n");
        AssertRefused(await box.PushAsync("origin", "main"), "Xylo#phone");
    }

    [Fact]
    public async Task A_list_saved_with_a_BOM_still_matches()
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllBytesAsync(
            box.TermsFile,
            [0xEF, 0xBB, 0xBF, .. System.Text.Encoding.ASCII.GetBytes($"{Term}\nOther\n")],
            TestContext.Current.CancellationToken);
        await box.CommitAsync("a.txt", $"{Term}\n");

        AssertRefused(await box.PushAsync("origin", "main"), Term);
    }

    // Each list holds two terms and a blank line, so a CR left in place shows as a term that does not
    // match, or as a third one. CRLF cannot go red on Windows: Git for Windows' sed and grep -f both
    // drop a CR before a newline by themselves, so there only the bare CR row bites. Both rows go
    // through the same tr, which CRLF needs on Linux, where those tools keep the CR.
    [Theory]
    [InlineData("\r\n")]
    [InlineData("\r")]
    public async Task A_CR_ends_a_line_of_the_list_whichever_tools_read_it(string lineEnd)
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllTextAsync(box.TermsFile, $"Other{lineEnd}{lineEnd}{Term}{lineEnd}", TestContext.Current.CancellationToken);
        await box.CommitAsync("a.txt", "clean\n");
        var (_, output) = await box.PushAsync("--dry-run", "origin", "main");
        Assert.Contains("checked against 2 term(s)", output, StringComparison.Ordinal);

        await box.CommitAsync("b.txt", $"{Term}\n");

        AssertRefused(await box.PushAsync("origin", "main"), Term);
    }

    [Fact]
    public async Task Matching_is_case_sensitive_and_a_pattern_can_bound_a_word()
    {
        using var box = await Sandbox.CreateAsync();
        await File.WriteAllTextAsync(box.TermsFile, @"\bQRS\b" + "\n", TestContext.Current.CancellationToken);

        await box.CommitAsync("a.txt", "qrs in lower case, and QRST as part of a longer word\n");
        var (exit, output) = await box.PushAsync("origin", "main");
        Assert.True(exit == 0, output);

        await box.CommitAsync("b.txt", "the word QRS alone\n");
        AssertRefused(await box.PushAsync("origin", "main"), "the word QRS alone");
    }

    // One commit would publish the terms, and no other check stops it: a list of \bWORD\b patterns does
    // not match its own lines, because the b sits next to the word.
    [Theory]
    [InlineData("terms.txt")]
    [InlineData("notes/terms.txt")]
    public async Task A_list_inside_the_repo_refuses_the_push_whatever_it_holds(string path)
    {
        using var box = await Sandbox.CreateAsync();
        var inRepo = Path.Combine(box.Clone, path);
        Directory.CreateDirectory(Path.GetDirectoryName(inRepo)!);
        await File.WriteAllTextAsync(inRepo, "# the list\n\\bQRS\\b\n\\bXYZ\\b\n", TestContext.Current.CancellationToken);
        await box.GitAsync("config", "ghidrasharp.downstreamTermsFile", inRepo);
        await box.GitAsync("add", "-A");
        await box.GitAsync("commit", "--quiet", "-m", "oops");

        AssertRefused(await box.PushAsync("origin", "main"), "inside this repository");
        Assert.Null(await box.RemoteHeadAsync());
    }

    [Fact]
    public async Task A_list_in_a_linked_worktree_of_the_repo_refuses_the_push()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");
        var linked = box.Clone + "-linked";
        await box.GitAsync("worktree", "add", "--quiet", "-b", "linked", linked);
        var inLinked = Path.Combine(linked, "terms.txt");
        File.Copy(box.TermsFile, inLinked);
        await box.GitAsync("config", "ghidrasharp.downstreamTermsFile", inLinked);

        AssertRefused(await box.PushAsync("origin", "main"), "inside this repository");
    }

    [Fact]
    public async Task An_exported_GIT_DIR_does_not_make_a_list_outside_the_repo_look_inside_it()
    {
        using var box = await Sandbox.CreateAsync();
        await box.CommitAsync("a.txt", "clean\n");

        var push = await box.TryGitWithVariableAsync("GIT_DIR", Path.Combine(box.Clone, ".git"), "push", "origin", "main");

        AssertChecked(push, commits: 1);
    }
}
