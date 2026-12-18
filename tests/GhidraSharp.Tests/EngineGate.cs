using Xunit.v3;

namespace Const24.GhidraSharp.Tests;

/// <summary>
/// How many test classes outside the <see cref="SerialCore"/> hold engines at once: <see cref="Width"/> on the suite's gate,
/// <see cref="Engines"/>. A class holds one slot however many servers it starts, a test for as long as it runs and a class
/// fixture that keeps a server across its class's tests for as long as it lives, so no holder waits on another and the gate
/// cannot deadlock (D256).
/// </summary>
internal sealed class EngineGate(int width) : IDisposable
{
    /// <summary>The suite's width: three Ghidra JVMs analyze beside the rest of the suite on the maintainer's machine.</summary>
    public const int Width = 3;

    private readonly SemaphoreSlim _slots = new(width, width);
    private readonly Lock _lock = new();
    private readonly Dictionary<Type, int> _holds = [];

    /// <summary>The gate every class outside the core passes, through <see cref="IEngineGated"/>.</summary>
    public static EngineGate Engines { get; } = new(Width);

    /// <summary>Holds a slot for <paramref name="holder"/>, waiting for one unless it holds one already.</summary>
    public async ValueTask EnterAsync(Type holder, CancellationToken ct)
    {
        lock (_lock)
        {
            if (_holds.TryGetValue(holder, out var held) && held > 0)
            {
                _holds[holder] = held + 1;
                return;
            }
        }
        await _slots.WaitAsync(ct);
        lock (_lock)
        {
            var held = _holds.GetValueOrDefault(holder);
            _holds[holder] = held + 1;
            if (held > 0)
            {
                // Another entry of the same holder took a slot while this one waited: one holder, one slot.
                _slots.Release();
            }
        }
    }

    /// <summary>Lets go of one entry of <paramref name="holder"/>, and of its slot with its last.</summary>
    public void Leave(Type holder)
    {
        lock (_lock)
        {
            // An entry canceled while it waited holds nothing to let go of.
            if (!_holds.TryGetValue(holder, out var held) || held == 0)
            {
                return;
            }
            _holds[holder] = held - 1;
            if (held == 1)
            {
                _slots.Release();
            }
        }
    }

    public void Dispose() => _slots.Dispose();

    public bool Holds(Type holder)
    {
        lock (_lock)
        {
            return _holds.GetValueOrDefault(holder) > 0;
        }
    }

    /// <summary>
    /// Refuses a start of an engine by a test outside the core whose class does not hold the gate: such a test would run
    /// beside every other engine of the suite with nothing to bound them (D256).
    /// </summary>
    public static void RequireHeld()
    {
        if (TestContext.Current.TestClass is not IXunitTestClass { Class: var testClass }
            || SerialCore.Holds(testClass)
            || Engines.Holds(testClass))
        {
            return;
        }
        throw new InvalidOperationException(
            $"{testClass.Name} starts an engine outside the serial core without the engine gate: its class takes {nameof(IEngineGated)}, or "
            + $"joins the core if it changes the environment, kills processes, holds locks or launches packages (D256)");
    }
}

/// <summary>
/// A test class outside the <see cref="SerialCore"/> that starts engines: each of its tests holds the suite's
/// <see cref="EngineGate"/> while it runs.
/// </summary>
internal interface IEngineGated : IAsyncLifetime
{
    ValueTask IAsyncLifetime.InitializeAsync() => EngineGate.Engines.EnterAsync(GetType(), TestContext.Current.CancellationToken);

    ValueTask IAsyncDisposable.DisposeAsync()
    {
        EngineGate.Engines.Leave(GetType());
        return ValueTask.CompletedTask;
    }
}
