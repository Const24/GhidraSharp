using System.Diagnostics;
using System.Runtime.Versioning;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The orphan-protection contract: a process placed in our job dies when the job handle closes.
/// That is what makes a hard-killed host (force-closed IDE, harness kill) take its server JVMs with
/// it instead of leaving them holding Ghidra project locks. Closing the handle is exactly what the
/// OS does for us when the owning process dies, so proving the kill-on-close configuration proves
/// the mechanism.
/// </summary>
public sealed class ProcessJobTests
{
    [Fact]
    public void A_process_the_job_cannot_take_is_reported_and_not_passed_off_as_tied()
    {
        using var neverStarted = new System.Diagnostics.Process();

        Assert.False(ProcessJob.TryAssign(neverStarted));
    }

    // The body is Windows-only by nature; SkipUnless makes it a skip, not a failure, elsewhere.
    [Fact]
    [SupportedOSPlatform("windows")]
    public void A_process_in_the_job_is_killed_when_the_job_handle_closes()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "job objects are a Windows mechanism");

        var job = ProcessJob.Create();
        Assert.NotEqual(0, job);

        // A cheap, self-terminating stand-in for a server JVM: long enough to outlive the test if
        // the job fails to kill it, short enough to never linger.
        using var child = Process.Start(new ProcessStartInfo("ping", "-n 30 127.0.0.1")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        })!;

        try
        {
            Assert.True(ProcessJob.AssignTo(job, child), "the OS refused to assign the process to the job");
            Assert.False(child.HasExited, "assignment must not disturb a running process");

            Assert.True(ProcessJob.CloseJob(job));

            Assert.True(child.WaitForExit(15_000), "the job did not kill its process when the handle closed");
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill(entireProcessTree: true);
            }
        }
    }
}
