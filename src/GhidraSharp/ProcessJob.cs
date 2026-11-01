using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Const24.GhidraSharp;

/// <summary>
/// Ties spawned server JVMs to this process's lifetime on Windows, so they die with it even when
/// nothing managed gets to run — a force-closed IDE, a harness killing the session, Task Manager.
/// </summary>
/// <remarks>
/// <see cref="GhidraServer.Dispose"/> only covers orderly shutdown. A hard kill leaves each JVM
/// running (Windows does not propagate death to children), holding a Ghidra project lock and a
/// gigabyte of heap, which then blocks the next run from opening the same project. A job object
/// with <c>JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE</c> makes the OS do the cleanup: when the last
/// handle to the job closes — which happens however this process dies — every process in it is
/// terminated. Non-Windows hosts fall back to orderly disposal only.
/// </remarks>
// SYSLIB1054 wants the LibraryImport source generator, which emits unsafe code and so needs
// AllowUnsafeBlocks — a project-wide switch this library deliberately keeps off for four blittable
// kernel32 calls. DllImport marshals them identically here.
#pragma warning disable SYSLIB1054
internal static class ProcessJob
{
    private const int JobObjectExtendedLimitInformation = 9;
    private const uint JobObjectLimitKillOnJobClose = 0x2000;

    // Created once and deliberately never closed: the handle must outlive every spawned server, and
    // closing it is precisely what kills them. The OS reclaims it when the process exits.
    private static readonly Lazy<nint> Job = new(
        () => OperatingSystem.IsWindows() ? Create() : 0,
        LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>
    /// Put <paramref name="process"/> under this process's kill-on-close job. Best effort: a failure
    /// leaves the process running unmanaged rather than failing the spawn.
    /// </summary>
    /// <returns>Whether it is in the job, which the caller has to be able to say: without it a hard kill leaves the process running.</returns>
    public static bool TryAssign(Process process)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }
        try
        {
            var job = Job.Value;
            return job != 0 && AssignTo(job, process);
        }
        catch (Exception)
        {
            // Orphan protection is a safety net, never a precondition for starting a server.
            return false;
        }
    }

    /// <summary>Put a process into <paramref name="job"/>. Returns whether the OS accepted it.</summary>
    internal static bool AssignTo(nint job, Process process) =>
        AssignProcessToJobObject(job, process.Handle);

    /// <summary>Close a job handle — which, with kill-on-close set, terminates everything in it.</summary>
    internal static bool CloseJob(nint job) => CloseHandle(job);

    /// <summary>Create an unnamed job configured to kill its processes when the last handle closes.</summary>
    [SupportedOSPlatform("windows")]
    internal static nint Create()
    {
        var job = CreateJobObjectW(0, 0);
        if (job == 0)
        {
            return 0;
        }

        var limits = new JobObjectExtendedLimit
        {
            BasicLimitInformation = new JobObjectBasicLimit { LimitFlags = JobObjectLimitKillOnJobClose },
        };
        var size = Marshal.SizeOf<JobObjectExtendedLimit>();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(limits, buffer, fDeleteOld: false);
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, buffer, (uint)size))
            {
                _ = CloseJob(job);
                return 0;
            }
            return job;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimit
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimit
    {
        public JobObjectBasicLimit BasicLimitInformation;
        public IoCounters IoInfo;
        public nuint ProcessMemoryLimit;
        public nuint JobMemoryLimit;
        public nuint PeakProcessMemoryUsed;
        public nuint PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint CreateJobObjectW(nint lpJobAttributes, nint lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(nint hJob, int infoClass, nint lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(nint hJob, nint hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);
}
#pragma warning restore SYSLIB1054
