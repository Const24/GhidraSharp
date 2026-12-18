namespace Const24.GhidraSharp.Tests;

/// <summary>
/// The one way a test says it cannot run here. By default that is a skip, and a skip reads as green;
/// with <see cref="StrictVariable"/> set it is a failure naming what is missing, so a green run means
/// the prerequisite was really there. A platform limit (no job objects off Windows) is not a missing
/// prerequisite and stays a plain <c>Assert.Skip*</c> with <c>OperatingSystem</c> as its whole condition.
/// </summary>
internal static class Prerequisite
{
    public const string StrictVariable = "GHIDRASHARP_REQUIRE_INTEGRATION";

    public static void Require(bool present, string reason) =>
        Require(present, reason, IsStrict(Environment.GetEnvironmentVariable(StrictVariable)));

    public static void Require(bool present, string reason, bool strict)
    {
        if (present)
        {
            return;
        }
        if (strict)
        {
            Assert.Fail($"{StrictVariable} is set and this test's prerequisite is missing: {reason}");
        }
        Assert.Skip(reason);
    }

    public static bool IsStrict(string? value) => IsOn(value);

    /// <summary>
    /// A run a person asks for by a variable of its own, as a sweep too long for every run is: off, the test skips in strict
    /// mode too, since nothing it needs is missing. A variable reads as <see cref="StrictVariable"/> does.
    /// </summary>
    public static void OptIn(string variable, string what) => OptedIn(variable, $"{what} runs only with {variable}=1");

    /// <summary>
    /// As <see cref="OptIn(string, string)"/>, for a variable that names what the run takes, a file or a row: its skip says
    /// what the variable names, which a value of 1 is not.
    /// </summary>
    public static void OptIn(string variable, string what, string names) => OptedIn(variable, $"{what} runs only with {variable} naming {names}");

    private static void OptedIn(string variable, string skip)
    {
        if (!IsOn(Environment.GetEnvironmentVariable(variable)))
        {
            Assert.Skip(skip);
        }
    }

    private static bool IsOn(string? value) => !string.IsNullOrEmpty(value) && value != "0";
}
