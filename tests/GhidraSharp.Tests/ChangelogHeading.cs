using System.Reflection;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Tests;

/// <summary>
/// A changelog's newest heading, read by the forms <c>Directory.Build.targets</c> defines for the pack guard. The build
/// puts them into this assembly's metadata, so a test and a pack cannot accept different headings.
/// </summary>
internal static class ChangelogHeading
{
    private static readonly string NewestHeading = Defined("ChangelogNewestHeading");
    private static readonly string LineHidingAHeading = Defined("ChangelogLineHidingAHeading");
    private static readonly string Unpublished = Defined("ChangelogUnpublishedHeading");
    private static readonly string Dated = Defined("ChangelogDatedHeading");

    /// <summary>The accepted forms in words, as the pack's refusal prints them.</summary>
    public static string Forms { get; } = Defined("ChangelogHeadingForms");

    /// <summary>The first line that starts a second-level heading, or an empty string where the text has none.</summary>
    public static string NewestIn(string changelog) => Regex.Match(changelog, NewestHeading).Value;

    /// <summary>
    /// The first line above the newest heading that Markdown could hide a heading with, or make one with that
    /// <see cref="NewestIn"/> does not see; an empty string where the text has none.
    /// </summary>
    public static string LineHidingAHeadingIn(string changelog) => Regex.Match(changelog, LineHidingAHeading).Value;

    public static bool IsDated(string heading) => Regex.IsMatch(heading, Dated);

    /// <summary>The version a heading names, or null for a heading in neither form.</summary>
    public static string? VersionOf(string heading)
    {
        var match = Regex.Match(heading, Unpublished);
        if (!match.Success)
        {
            match = Regex.Match(heading, Dated);
        }
        return match.Success ? match.Groups[1].Value : null;
    }

    private static string Defined(string name) =>
        typeof(ChangelogHeading).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Single(a => a.Key == name).Value
        ?? throw new InvalidOperationException($"the build gave {name} no value");
}
