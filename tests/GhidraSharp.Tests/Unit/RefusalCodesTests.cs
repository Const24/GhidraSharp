using System.ComponentModel;
using System.Reflection;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// A caller branches on a refusal code, so a list that says "one of" and leaves a code out tells it that code cannot
/// come back, and a promise that a refusal wrote nothing tells it nothing needs undoing. The server's own source is the
/// only place that says which codes it returns, and which after it has written.
/// </summary>
public sealed partial class RefusalCodesTests
{
    [Fact]
    public void Every_list_of_define_function_refusals_names_each_code_the_server_returns_and_no_other()
    {
        Prerequisite.Require(RepoLayout.Root is not null, "not run from the repo");
        var root = RepoLayout.Root!;
        var returned = Returned(Read(root, "server", "src", "main", "java", "io", "github", "const24", "ghidrasharp", "server", "engine", "GhidraLibraryEngine.java"));
        Assert.NotEmpty(returned);

        var description = typeof(AnnotationTools).GetMethod(nameof(AnnotationTools.DefineFunction))!
            .GetCustomAttribute<DescriptionAttribute>()!.Description;
        var lists = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal)
        {
            ["DefineFunctionOutcome.Refusal"] = Codes(Between(Read(root, "src", "GhidraSharp", "Model.Markup.cs"), "when one was:", "</summary>"), @"<c>(\w+)</c>"),
            ["DefineFunctionReply.refusal"] = Codes(Between(Read(root, "proto", "ghidrasharp.proto"), "Otherwise one of", "string refusal"), @"(\w+)"),
            ["define_function"] = Codes(Between(description, "refusal is one of", ", and the program"), @"(\w+)"),
        };

        Assert.All(lists, list => Assert.True(
            list.Value.SetEquals(returned),
            $"{list.Key} lists {string.Join(", ", list.Value)}; the server returns {string.Join(", ", returned)}"));
    }

    [Fact]
    public void Every_list_of_define_struct_refusals_names_each_code_the_server_returns_and_no_other()
    {
        Prerequisite.Require(RepoLayout.Root is not null, "not run from the repo");
        var root = RepoLayout.Root!;
        var java = Read(root, "server", "src", "main", "java", "io", "github", "const24", "ghidrasharp", "server", "engine", "StructDefiner.java");
        // Each code is a literal handed to Built.refused, and differs is the one given where a type was compared.
        var returned = Codes(java, @"Built\.refused\(""(\w+)""");
        Assert.NotEmpty(returned);
        Assert.Contains("replace ? REPLACED : DIFFERS", java, StringComparison.Ordinal);
        returned.Add("differs");

        var description = typeof(AnnotationTools).GetMethod(nameof(AnnotationTools.DefineStruct))!
            .GetCustomAttribute<DescriptionAttribute>()!.Description;
        var lists = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal)
        {
            ["DefineStructOutcome.Refusal"] = Codes(Between(Read(root, "src", "GhidraSharp", "Model.Data.cs"), "when every type stands as stated:", "The last means"), @"<c>(\w+)</c>"),
            ["DefineStructReply.refusal"] = Codes(Between(Read(root, "proto", "ghidrasharp.proto"), "stands as stated; else one of", "; nothing was written"), @"(\w+)"),
            ["define_struct"] = Codes(Between(description, "a refusal, one of", ", with reason"), @"(\w+)"),
        };

        Assert.All(lists, list => Assert.True(
            list.Value.SetEquals(returned),
            $"{list.Key} lists {string.Join(", ", list.Value)}; the server returns {string.Join(", ", returned)}"));
    }

    // defineAt runs inside the transaction mutate commits, after DisassembleCommand has decoded, so a refusal it gives
    // leaves that code in the program (D113).
    [Fact]
    public void Every_promise_that_a_refusal_leaves_the_program_as_it_was_excepts_each_refusal_given_after_decoding()
    {
        Prerequisite.Require(RepoLayout.Root is not null, "not run from the repo");
        var root = RepoLayout.Root!;
        var java = Read(root, "server", "src", "main", "java", "io", "github", "const24", "ghidrasharp", "server", "engine", "GhidraLibraryEngine.java");
        var afterDecoding = Returned(java, Between(java, "DefineFunctionResult defineAt(", "\n    private static"));
        Assert.NotEmpty(afterDecoding);

        var description = typeof(AnnotationTools).GetMethod(nameof(AnnotationTools.DefineFunction))!
            .GetCustomAttribute<DescriptionAttribute>()!.Description;
        var promises = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["DefineFunctionOutcome"] = Between(Read(root, "src", "GhidraSharp", "Model.Markup.cs"), "<summary>", "</summary>"),
            ["rpc DefineFunction"] = CommentAbove(Read(root, "proto", "ghidrasharp.proto"), "rpc DefineFunction("),
            ["define_function"] = description,
        };

        Assert.All(promises, promise =>
        {
            var at = promise.Value.IndexOf("as it was", StringComparison.Ordinal);
            Assert.True(at >= 0, $"{promise.Key} no longer says what a refusal leaves; this test holds that sentence");
            Assert.All(afterDecoding, code => Assert.True(
                promise.Value.IndexOf(code, at, StringComparison.Ordinal) >= 0,
                $"{promise.Key} says a refusal leaves the program as it was, and does not except {code}, which the server gives after decoding"));
        });
    }

    // Each code is a literal or a constant handed to DefineFunctionResult.refused.
    private static SortedSet<string> Returned(string java) => Returned(java, java);

    private static SortedSet<string> Returned(string java, string part)
    {
        var constants = Constant().Matches(java).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value, StringComparer.Ordinal);
        return new SortedSet<string>(
            Refused().Matches(part).Select(m => m.Groups["code"].Success ? m.Groups["code"].Value : constants[m.Groups["constant"].Value]),
            StringComparer.Ordinal);
    }

    private static string CommentAbove(string text, string declaration)
    {
        var lines = text.Split('\n');
        var at = Array.FindIndex(lines, line => line.TrimStart().StartsWith(declaration, StringComparison.Ordinal));
        Assert.True(at >= 0, $"'{declaration}' is not there");
        var start = at;
        while (start > 0 && lines[start - 1].TrimStart().StartsWith("//", StringComparison.Ordinal))
        {
            start--;
        }
        return string.Join(' ', lines[start..at].Select(line => line.Trim().TrimStart('/').Trim()));
    }

    private static SortedSet<string> Codes(string text, string pattern) =>
        new(Regex.Matches(text, pattern).Select(m => m.Groups[1].Value), StringComparer.Ordinal);

    private static string Between(string text, string from, string to)
    {
        var start = text.IndexOf(from, StringComparison.Ordinal);
        Assert.True(start >= 0, $"'{from}' is not there");
        start += from.Length;
        var end = text.IndexOf(to, start, StringComparison.Ordinal);
        Assert.True(end >= 0, $"'{to}' does not follow '{from}'");
        return text[start..end];
    }

    private static string Read(string root, params string[] path) => File.ReadAllText(Path.Combine([root, .. path]));

    [GeneratedRegex(@"DefineFunctionResult\.refused\(\s*(?:""(?<code>\w+)""|(?<constant>[A-Z_]+)\b)")]
    private static partial Regex Refused();

    [GeneratedRegex(@"static final String ([A-Z_]+) = ""(\w+)""")]
    private static partial Regex Constant();
}
