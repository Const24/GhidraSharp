using System.Diagnostics;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp;

/// <summary>Tells a host that asked that a call is still working: minutes of silence are what make one give up on an import going fine (D83).</summary>
internal static class CallProgress
{
    private static readonly TimeSpan Every = TimeSpan.FromSeconds(10);

    public static McpRequestHandler<CallToolRequestParams, CallToolResult> Report(
        McpRequestHandler<CallToolRequestParams, CallToolResult> next) =>
        async (context, ct) =>
        {
            if (context.Params?.ProgressToken is not { } token)
            {
                return await next(context, ct).ConfigureAwait(false);
            }
            using var callOver = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var reporting = ReportEveryAsync(context.Server, token, callOver.Token);
            try
            {
                return await next(context, ct).ConfigureAwait(false);
            }
            finally
            {
                // Waited for, because a report must not come after the reply it is about.
                await callOver.CancelAsync().ConfigureAwait(false);
                await reporting.ConfigureAwait(false);
            }
        };

    private static async Task ReportEveryAsync(McpServer server, ProgressToken token, CancellationToken callOver)
    {
        var clock = Stopwatch.StartNew();
        using var timer = new PeriodicTimer(Every);
        try
        {
            while (await timer.WaitForNextTickAsync(callOver).ConfigureAwait(false))
            {
                var seconds = (int)clock.Elapsed.TotalSeconds;
                var report = new ProgressNotificationValue { Progress = seconds, Message = $"still working, {seconds} seconds so far" };
                await server.NotifyProgressAsync(token, report, cancellationToken: callOver).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // The call is over, or a report could not be sent, which costs the report and never the call.
        }
    }
}
