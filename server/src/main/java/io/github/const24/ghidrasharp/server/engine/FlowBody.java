package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.InstructionBlock;
import ghidra.program.model.lang.InstructionError;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.RefTypeFactory;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;

/**
 * The body a function made at an address would have, where no function holds it, with nothing written: what
 * define_function gives there, which decodes from the entry and then follows flow over the listing.
 */
final class FlowBody {

    static final int DEFAULT_INSTRUCTIONS = 16384;
    static final int MAX_INSTRUCTIONS = 65536;

    /** An instruction of the body, and whether it was decoded here because the listing holds none there. */
    record Found(Instruction instruction, boolean decoded) {
    }

    /** A place flow went on to and could not be followed, as define_function's decoding_stopped names one. */
    record Stop(Address address, String reason) {
    }

    record Walk(AddressSetView body, List<Found> instructions, Set<Function> callees, boolean truncated, List<Stop> stops) {
    }

    // Where flow goes on to, with the context it carries there where no instruction stands yet, and how it got
    // there: a place reached from the listing is followed only into the listing, as FollowFlow does, and on a
    // fall-through only where an instruction starts.
    private record Pending(Address at, RegisterValue context, boolean fromListing, boolean fallThrough) {
    }

    private final Program program;
    private final Listing listing;
    private final FunctionManager functions;
    private final Disassembler decoder;
    private final Register contextRegister;
    private final int cap;
    private final TreeMap<Address, Found> found = new TreeMap<>();
    // The instructions flow was followed from: a delay slot is in the body without being one, so that a branch
    // into it is followed from it too (FollowFlow keeps its slots apart the same way).
    private final AddressSet followed = new AddressSet();
    private final TreeMap<Address, String> stops = new TreeMap<>();
    private final Deque<Pending> pending = new ArrayDeque<>();

    private FlowBody(Program program, int cap) {
        this.program = program;
        this.listing = program.getListing();
        this.functions = program.getFunctionManager();
        this.decoder = Disassembler.getDisassembler(program, TaskMonitor.DUMMY, null);
        Register base = program.getLanguage().getContextBaseRegister();
        this.contextRegister = base == null || base == Register.NO_CONTEXT ? null : base;
        this.cap = cap;
    }

    /** The address flow starts at: the one asked, without the low bit a language keeps its instruction set in. */
    static Address entryOf(Program program, Address asked) {
        return PseudoDisassembler.getTargetContextRegisterValueForDisassembly(program, asked) == null
                ? asked
                : asked.getNewAddress(asked.getOffset() & ~1L);
    }

    /** From an address no function holds, which InstructionDecoder.whyNotAnEntry lets through. */
    static Walk from(Program program, Address asked, int cap) {
        FlowBody walk = new FlowBody(program, cap);
        Address entry = entryOf(program, asked);
        walk.pending.push(new Pending(
                entry, PseudoDisassembler.getTargetContextRegisterValueForDisassembly(program, asked), false, false));
        boolean truncated = false;
        while (!walk.pending.isEmpty()) {
            Pending next = walk.pending.pop();
            if (walk.followed.contains(next.at())) {
                continue;
            }
            if (walk.found.size() >= cap) {
                truncated = true;
                break;
            }
            walk.follow(next);
        }
        AddressSet reached = new AddressSet();
        for (Found f : walk.found.values()) {
            reached.addRange(f.instruction().getMinAddress(), f.instruction().getMaxAddress());
        }
        AddressSetView body = withoutOtherFunctions(program, entry, reached);
        List<Found> instructions = new ArrayList<>();
        Set<Function> callees = new LinkedHashSet<>();
        for (Found f : walk.found.values()) {
            if (body.contains(f.instruction().getMinAddress())) {
                instructions.add(f);
                walk.addCallees(f, callees);
            }
        }
        List<Stop> stops = new ArrayList<>(walk.stops.size());
        walk.stops.forEach((at, reason) -> stops.add(new Stop(at, reason)));
        return new Walk(body, instructions, callees, truncated, stops);
    }

    private void follow(Pending next) {
        Address at = next.at();
        Instruction listed = listing.getInstructionAt(at);
        if (listed != null) {
            followListed(listed);
            return;
        }
        Instruction holder = listing.getInstructionContaining(at);
        if (next.fromListing()) {
            // FollowFlow takes the instruction holding a jump's target, and a fall-through only where one starts.
            if (holder != null && !next.fallThrough()) {
                pending.push(new Pending(holder.getMinAddress(), null, true, false));
            }
            return;
        }
        if (holder != null) {
            stops.put(at, "the instruction at " + holder.getMinAddress() + " holds it");
            return;
        }
        if (listing.getDefinedDataContaining(at) != null) {
            stops.put(at, "defined data holds it");
            return;
        }
        decodeFrom(at, next.context());
    }

    // What CreateFunctionCmd's FollowFlow does at an instruction the listing holds: its recorded flow references
    // but calls and indirections, not into a function's entry, and its fall-through.
    private void followListed(Instruction ins) {
        followed.addRange(ins.getMinAddress(), ins.getMaxAddress());
        found.put(ins.getMinAddress(), new Found(ins, false));
        Instruction slot = ins;
        for (int i = 0; i < ins.getDelaySlotDepth(); i++) {
            slot = slot.getNext();
            if (slot == null) {
                break;
            }
            found.putIfAbsent(slot.getMinAddress(), new Found(slot, false));
        }
        for (Reference ref : ins.getReferencesFrom()) {
            RefType type = ref.getReferenceType();
            Address to = ref.getToAddress();
            if (type.isFlow() && isFollowed(type) && to.isMemoryAddress() && functions.getFunctionAt(to) == null) {
                pending.push(new Pending(to, null, true, false));
            }
        }
        Address fall = ins.getFallThrough();
        if (fall != null && functions.getFunctionAt(fall) == null) {
            pending.push(new Pending(fall, null, true, true));
        }
    }

    // The disassembler's own block, which it decodes without writing: one run of fall-throughs, ended by a call,
    // by an instruction nothing follows, by bytes that decode to nothing, or by the count.
    private void decodeFrom(Address at, RegisterValue context) {
        InstructionBlock block = decoder.pseudoDisassembleBlock(at, context, cap - found.size());
        if (block == null) {
            stops.put(at, "the address is not aligned for an instruction");
            return;
        }
        InstructionError error = block.getInstructionConflict();
        Address refused = error == null ? null : error.getInstructionAddress();
        Iterator<Instruction> decoded = block.iterator();
        Address onward = null;
        boolean first = true;
        while (decoded.hasNext()) {
            Instruction ins = decoded.next();
            Address start = ins.getMinAddress();
            if (start.equals(refused)) {
                // The block holds the instruction it refused, and the disassembler writes nothing from it on.
                break;
            }
            List<Instruction> slots = new ArrayList<>();
            Address end = ins.getMaxAddress();
            for (int i = 0; i < ins.getDelaySlotDepth() && decoded.hasNext(); i++) {
                Instruction slot = decoded.next();
                slots.add(slot);
                end = slot.getMaxAddress();
            }
            onward = null;
            if (!first) {
                if (functions.getFunctionAt(start) != null) {
                    // Another function starts here, and a body does not fall into one.
                    return;
                }
                if (listing.getInstructionAt(start) != null) {
                    pending.push(new Pending(start, null, false, true));
                    return;
                }
            }
            first = false;
            String conflict = whatTheListingHolds(start, end);
            if (conflict != null) {
                stops.put(start, conflict);
                return;
            }
            followed.addRange(start, ins.getMaxAddress());
            found.put(start, new Found(ins, true));
            for (Instruction slot : slots) {
                found.putIfAbsent(slot.getMinAddress(), new Found(slot, true));
            }
            Address[] flows = ins.getFlows();
            RegisterValue carried = contextRegister == null
                    ? null
                    : program.getProgramContext().getFlowValue(ins.getRegisterValue(contextRegister));
            for (Address to : flows) {
                if (!to.isMemoryAddress()) {
                    continue;
                }
                FlowType type = flowType(ins, to);
                // The disassembler makes no reference for a jump to the next instruction of one that falls through.
                boolean isFallThrough = type.isJump() && ins.hasFallthrough() && to.equals(ins.getMaxAddress().next());
                if (!isFallThrough && isFollowed(type) && functions.getFunctionAt(to) == null) {
                    pending.push(new Pending(to, carried, false, false));
                }
            }
            if (!ins.hasFallthrough()) {
                return;
            }
            if (flows.length == 1 && ins.getFlowType().isCall() && neverReturns(flows[0])) {
                // The disassembler gives such a call no fall-through, and its block went on only because a block
                // decoded without writing does not look at where it flows.
                return;
            }
            onward = end.next();
        }
        if (error != null) {
            stops.putIfAbsent(refused == null ? at : refused, error.getConflictMessage());
        } else if (onward != null) {
            // The decoder keeps the context a block ends with for where it falls through to.
            pending.push(new Pending(onward, null, false, true));
        }
    }

    private String whatTheListingHolds(Address start, Address end) {
        AddressSet range = new AddressSet(start, end);
        Instruction holder = listing.getInstructionContaining(start);
        if (holder == null) {
            var inside = listing.getInstructions(range, true);
            holder = inside.hasNext() ? inside.next() : null;
        }
        if (holder != null) {
            return "the bytes decode into the instruction at " + holder.getMinAddress();
        }
        if (listing.getDefinedDataContaining(start) != null || listing.getDefinedData(range, true).hasNext()) {
            return "the bytes decode into defined data";
        }
        return null;
    }

    private static FlowType flowType(Instruction ins, Address to) {
        FlowType type = RefTypeFactory.getDefaultFlowType(ins, to, false);
        return type == null ? RefType.INVALID : type;
    }

    // CreateFunctionCmd.getFunctionBody's list of what a body does not follow.
    private static boolean isFollowed(RefType type) {
        return !type.equals(RefType.COMPUTED_CALL) && !type.equals(RefType.CONDITIONAL_CALL)
                && !type.equals(RefType.UNCONDITIONAL_CALL) && !type.equals(RefType.INDIRECTION);
    }

    private boolean neverReturns(Address target) {
        Function callee = functions.getFunctionAt(target);
        return callee != null && callee.hasNoReturn();
    }

    // Function.getCalledFunctions' rule: a call reference from the body to a function's entry.
    private void addCallees(Found f, Set<Function> callees) {
        Instruction ins = f.instruction();
        if (f.decoded()) {
            for (Address to : ins.getFlows()) {
                if (to.isMemoryAddress() && flowType(ins, to).isCall()) {
                    addFunctionAt(to, callees);
                }
            }
            return;
        }
        for (Reference ref : program.getReferenceManager().getReferencesFrom(ins.getMinAddress())) {
            if (ref.getReferenceType().isCall()) {
                addFunctionAt(ref.getToAddress(), callees);
            }
        }
    }

    private void addFunctionAt(Address to, Set<Function> callees) {
        Function callee = functions.getFunctionAt(to);
        if (callee != null) {
            callees.add(callee);
        }
    }

    // What CreateFunctionCmd.subtractBodyFromExisting leaves of a new body that reaches into other functions' bodies,
    // worked out without changing theirs: it takes from a function that starts lower what lies from the new entry
    // to the new body's end, and from one that starts higher what lies below its entry.
    private static AddressSetView withoutOtherFunctions(Program program, Address entry, AddressSetView reached) {
        AddressSetView body = reached;
        Iterator<Function> others = program.getFunctionManager().getFunctionsOverlapping(reached);
        while (others.hasNext() && !body.isEmpty()) {
            Function other = others.next();
            Address otherEntry = other.getEntryPoint();
            AddressSetView otherBody = other.getBody();
            // A function of one address stands for code not decoded yet, and its body is what flow gives it.
            if (otherBody.getNumAddresses() == 1) {
                otherBody = CreateFunctionCmd.getFunctionBody(program, otherEntry, false, TaskMonitor.DUMMY);
                if (otherBody.contains(entry)) {
                    continue;
                }
            }
            Address taken = otherEntry.compareTo(entry) < 0 ? body.getMaxAddress() : otherEntry.previous();
            if (taken.compareTo(entry) >= 0) {
                otherBody = otherBody.subtract(new AddressSet(entry, taken));
            }
            body = body.subtract(otherBody);
        }
        return body;
    }
}
