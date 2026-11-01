using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Read-only code views: decompilation, function detail, disassembly listing.</summary>
[McpServerToolType]
public sealed class CodeTools
{
    internal const string CallersScope =
        "no function has a recorded call to this one. An indirect call analysis did not resolve is not " +
        "counted, nor is code outside any function: xrefs with direction 'to' lists every recorded reference.";

    [McpServerTool(Name = "decompile", ReadOnly = true)]
    [Description("Decompile a function to C by name or entry address; large output is truncated at a line boundary with an offset to continue. The reply names the language and compiler spec it was decompiled under.")]
    public static async Task<object> Decompile(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function name (e.g. FUN_00401000) or an address in it (e.g. 0x401000). A name several functions have is refused with their entries, because it does not say which.")] string nameOrAddress,
        [Description("Character offset to resume a previously truncated decompilation.")] int offset = 0,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await DecompileOf(lease.Session.Client, nameOrAddress, offset, ct).ConfigureAwait(false);
    }

    internal static async Task<object> DecompileOf(GhidraClient client, string nameOrAddress, int offset, CancellationToken ct)
    {
        var function = await ResolveFunctionAsync(client, nameOrAddress, includeCallers: false, ct).ConfigureAwait(false);
        var d = await client.DecompileAtAsync(function.EntryPoint, ct: ct).ConfigureAwait(false);
        return new
        {
            signature = d.Signature,
            entry = d.EntryPoint,
            is_success = d.IsSuccess,
            error = d.Error,
            language = s.Language,
            compiler_spec = s.CompilerSpec,
            code = Truncate.Text(d.CCode, offset),
        };
    }

    [McpServerTool(Name = "function", ReadOnly = true)]
    [Description(
        "Function detail by name or address: 'summary' for the prototype, 'full' to also include parameters, " +
        "locals, callers and decompiled C. When the decompiler fails, 'full' still returns the rest, with " +
        "decompile_error in place of decompilation.")]
    public static async Task<object> Function(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function name or an address in it. A name several functions have is refused with their entries, because it does not say which.")] string nameOrAddress,
        [Description("'summary' (default) or 'full'."), AllowedValues("summary", "full")] string detail = "summary",
        [Description("Character offset to resume a truncated decompilation (detail='full' only).")] int offset = 0,
        CancellationToken ct = default)
    {
        var full = ParseDetail(detail);
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FunctionOf(lease.Session.Client, nameOrAddress, full, offset, ct).ConfigureAwait(false);
    }

    // Refused before the lease, so a typo does not pay to bring a suspended program back.
    internal static bool ParseDetail(string detail) =>
        detail?.ToLowerInvariant() switch
        {
            "full" => true,
            "summary" => false,
            _ => throw new McpException($"unknown detail '{detail}'; use summary or full"),
        };

    internal static async Task<object> FunctionOf(
        GhidraClient client, string nameOrAddress, bool full, int offset, CancellationToken ct)
    {
        var fd = await ResolveFunctionAsync(client, nameOrAddress, full, ct).ConfigureAwait(false);

        if (!full)
        {
            return new
            {
                name = fd.Name,
                entry = fd.EntryPoint,
                signature = fd.Signature,
                return_type = fd.ReturnType,
                calling_convention = fd.CallingConvention,
            };
        }

        // By entry, so nothing can put one function's code beside another's signature.
        var dc = await client.DecompileAtAsync(fd.EntryPoint, ct: ct).ConfigureAwait(false);
        return new
        {
            language = s.Language,
            compiler_spec = s.CompilerSpec,
            name = fd.Name,
            entry = fd.EntryPoint,
            signature = fd.Signature,
            return_type = fd.ReturnType,
            calling_convention = fd.CallingConvention,
            parameters = fd.Parameters.Select(p => new { name = p.Name, type = p.DataType, storage = p.Storage }).ToList(),
            locals = fd.Locals.Select(p => new { name = p.Name, type = p.DataType, storage = p.Storage }).ToList(),
            callers = fd.Callers,
            callers_scope = fd.Callers is { Count: 0 } ? CallersScope : null,
            decompilation = dc.IsSuccess ? Truncate.Text(dc.CCode, offset) : null,
            decompile_error = dc.IsSuccess ? null : dc.Error,
        };
    }

    [McpServerTool(Name = "listing", ReadOnly = true)]
    [Description("Disassembly listing at an address; count of 0 or less reads the whole containing function, in address order. Paginated.")]
    public static async Task<object> Listing(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("With a count, where to start (hex); with none, any address in the function.")] string address,
        [Description("Maximum instructions to read; 0 or less reads the containing function.")] int count = 0,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 200,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var ins = await s.Client.GetInstructionsAsync(address, count, ct).ConfigureAwait(false);
        var rows = ins.Select(i => new
        {
            address = i.Address,
            mnemonic = i.Mnemonic,
            text = i.Representation,
            bytes_hex = Convert.ToHexString(i.Bytes),
            length = i.Length,
        }).ToList();
        // count<=0 means "the whole containing function", and the survey tool deliberately points at
        // the biggest ones — so this default is exactly where an unpaged dump would hurt.
        return Paginate.Of(rows, offset, limit);
    }

    // Resolve an argument that may be either a name or an address. A name of pure hex characters is
    // legal and real (dead, beef, cafe are applied names an analyst writes), so a syntactic guess
    // would silently read address 0xdead instead of the function called "dead". Try the name first
    // and fall back to the address: one extra round trip, only on input that could be either. A name
    // several functions have is an answer, and not a reason to try it as an address.
    internal static async Task<FunctionDetail> ResolveFunctionAsync(
        GhidraClient client, string nameOrAddress, bool includeCallers, CancellationToken ct)
    {
        if (nameOrAddress.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return await client.GetFunctionAtAsync(nameOrAddress, includeCallers, ct).ConfigureAwait(false);
        }
        try
        {
            return await client.GetFunctionByNameAsync(nameOrAddress, includeCallers, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not AmbiguousFunctionNameException && CouldBeAnAddress(nameOrAddress))
        {
            return await client.GetFunctionAtAsync(nameOrAddress, includeCallers, ct).ConfigureAwait(false);
        }
    }

    // Bare hex, or as a tool prints one in a space of its own: ram:00401000, EXTERNAL:00000001. A qualified
    // name has two colons together, so Foo::bad is not one.
    private static bool CouldBeAnAddress(string value)
    {
        var colon = value.IndexOf(':', StringComparison.Ordinal);
        var digits = colon >= 0 && colon == value.LastIndexOf(':') ? value[(colon + 1)..] : value;
        return digits.Length > 0 && digits.All(Uri.IsHexDigit);
    }
}
