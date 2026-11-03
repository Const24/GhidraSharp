using System.ComponentModel;
using System.Reflection;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// A caller branches on a refusal code, so a list that says "one of" and leaves a code out tells it that code cannot
/// come back. Three lists name them, and the server's own source is the only place that says which it returns.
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

    // Each code is a literal or a constant handed to DefineFunctionResult.refused.
    private static SortedSet<string> Returned(string java)
    {
        var constants = Constant().Matches(java).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value, StringComparer.Ordinal);
        return new SortedSet<string>(
            Refused().Matches(java).Select(m => m.Groups["code"].Success ? m.Groups["code"].Value : constants[m.Groups["constant"].Value]),
            StringComparer.Ordinal);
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
