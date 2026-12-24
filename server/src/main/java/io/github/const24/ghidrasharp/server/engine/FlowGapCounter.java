package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.FlowGapSite;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.FlowGapSitesResult;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.FlowGapsResult;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.Tally;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Finds what the call and flow records of a program cannot show. None of it says the rest is complete. */
final class FlowGapCounter {

    static final String JUMP = "unresolved_computed_jump";
    static final String CALL_SITE = "unresolved_call_site";
    static final String UNDECODABLE = "undecodable_flow_target";
    static final String NO_FUNCTION = "call_into_no_function";
    static final String INTO_INSTRUCTION = "flow_into_instruction";
    static final String MISALIGNED = "misaligned_instruction";
    static final List<String> KINDS = List.of(JUMP, CALL_SITE, UNDECODABLE, NO_FUNCTION, INTO_INSTRUCTION, MISALIGNED);

    static final int DEFAULT_SITES = 100;
    static final int MAX_SITES = 1000;
    private static final int SAMPLES = 10;
    // Enough for the longest instruction a language reads from a place it is handed.
    static final int PLACE_BYTES = 16;

    /** One gap at one instruction; the target is null for a kind that has none. */
    private interface Sink {
        void site(String kind, Instruction instruction, Address target);
    }

    private final Program program;
    private final Listing listing;
    private final PseudoDisassembler decoder;
    private final Map<Address, Boolean> decodesToNothing = new HashMap<>();
    private InstructionAlignment alignment;

    private final Lowest jumps = new Lowest();
    private final Lowest callSites = new Lowest();
    private final Lowest noFunction = new Lowest();
    private final Lowest misaligned = new Lowest();
    private final TreeSet<Address> undecodable = new TreeSet<>();
    private final TreeSet<Address> intoInstruction = new TreeSet<>();
    private int unattributedCallRefs;
    private final Runs outsideFunctions = new Runs();

    FlowGapCounter(Program program) {
        this.program = program;
        this.listing = program.getListing();
        this.decoder = new PseudoDisassembler(program);
    }

    void countWholeProgram() {
        // The body range the last instruction looked up lies in: one more that starts in it needs no look-up.
        AddressRange held = null;
        for (Instruction instruction : listing.getInstructions(true)) {
            visit(instruction, this::tally);
            Address at = instruction.getMinAddress();
            if (held != null && held.contains(at)) {
                continue;
            }
            Function holder = program.getFunctionManager().getFunctionContaining(at);
            if (holder != null) {
                held = holder.getBody().getRangeContaining(at);
                continue;
            }
            outsideFunctions.add(instruction);
            if (instruction.getFlowType().isCall()) {
                for (Reference reference : instruction.getReferencesFrom()) {
                    if (reference.getReferenceType().isCall()) {
                        unattributedCallRefs++;
                    }
                }
            }
        }
    }

    void countFunction(Function function) {
        for (Instruction instruction : listing.getInstructions(function.getBody(), true)) {
            visit(instruction, this::tally);
        }
        for (Reference reference : program.getReferenceManager().getReferencesTo(function.getEntryPoint())) {
            if (reference.getReferenceType().isCall()
                    && program.getFunctionManager().getFunctionContaining(reference.getFromAddress()) == null) {
                unattributedCallRefs++;
            }
        }
    }

    /** A page of the gaps at the instructions of a range, in address order; every row of one instruction is on one page. */
    FlowGapSitesResult sites(Set<String> kinds, AddressSetView range, int limit) {
        List<FlowGapSite> out = new ArrayList<>();
        List<FlowGapSite> here = new ArrayList<>();
        for (Instruction instruction : listing.getInstructions(range, true)) {
            here.clear();
            visit(instruction, (kind, at, target) -> {
                if (kinds.contains(kind)) {
                    Function holder = program.getFunctionManager().getFunctionContaining(at.getMinAddress());
                    // A call to where no function starts can still land in one: its middle, which a function defined
                    // there would be carved out of.
                    Function around = kind.equals(NO_FUNCTION) ? program.getFunctionManager().getFunctionContaining(target) : null;
                    here.add(new FlowGapSite(kind, at.getMinAddress().toString(),
                            holder == null ? "" : holder.getEntryPoint().toString(), holder == null ? "" : holder.getName(),
                            target == null ? "" : target.toString(),
                            around == null ? "" : around.getEntryPoint().toString(), around == null ? "" : around.getName()));
                }
            });
            if (!out.isEmpty() && out.size() + here.size() > limit) {
                return new FlowGapSitesResult(true, "", out, instruction.getMinAddress().toString());
            }
            out.addAll(here);
        }
        return new FlowGapSitesResult(true, "", out, "");
    }

    private void tally(String kind, Instruction instruction, Address target) {
        switch (kind) {
            case JUMP -> jumps.add(instruction.getMinAddress());
            case CALL_SITE -> callSites.add(instruction.getMinAddress());
            case NO_FUNCTION -> noFunction.add(instruction.getMinAddress());
            case MISALIGNED -> misaligned.add(instruction.getMinAddress());
            case UNDECODABLE -> undecodable.add(target);
            case INTO_INSTRUCTION -> intoInstruction.add(target);
            default -> throw new IllegalStateException(kind);
        }
    }

    private void visit(Instruction instruction, Sink sink) {
        FlowType flow = instruction.getFlowType();
        if (flow.isComputed() && instruction.getFlows().length == 0) {
            if (flow.isCall()) {
                sink.site(CALL_SITE, instruction, null);
            } else if (flow.isJump()) {
                sink.site(JUMP, instruction, null);
            }
        }
        // A call whose target is on record is an edge only where a function starts at the target.
        for (Reference reference : instruction.getReferencesFrom()) {
            Address to = reference.getToAddress();
            if (reference.getReferenceType().isCall() && to.isMemoryAddress()
                    && program.getFunctionManager().getFunctionAt(to) == null) {
                sink.site(NO_FUNCTION, instruction, to);
            }
        }
        visitOnward(instruction, sink);
        if (alignment().isOff(instruction.getMinAddress())) {
            sink.site(MISALIGNED, instruction, null);
        }
    }

    // Where the flow goes on, by a fall-through, a jump or a call, and no instruction starts. A place inside an
    // instruction is one story. A place whose bytes decode to nothing is the other: data there or no bytes is neither,
    // and bytes that do decode were left for some other reason.
    private void visitOnward(Instruction instruction, Sink sink) {
        List<Address> onward = new ArrayList<>(2);
        // A delay slot's fall-through is the branch's to state.
        if (!instruction.isInDelaySlot() && instruction.getFallThrough() != null) {
            onward.add(instruction.getFallThrough());
        }
        for (Address to : instruction.getFlows()) {
            onward.add(to);
        }
        for (Address to : onward) {
            if (listing.getInstructionAt(to) != null) {
                continue;
            }
            if (listing.getInstructionContaining(to) != null) {
                sink.site(INTO_INSTRUCTION, instruction, to);
            } else if (decodesToNothing.computeIfAbsent(to, this::decodesToNothing)) {
                sink.site(UNDECODABLE, instruction, to);
            }
        }
    }

    private boolean decodesToNothing(Address at) {
        MemoryBlock block = program.getMemory().getBlock(at);
        if (block == null || !block.isInitialized()) {
            return false;
        }
        Data data = listing.getDefinedDataContaining(at);
        if (data != null) {
            return false;
        }
        try {
            // Null is how it says the bytes are no instruction: it catches the UnknownInstructionException itself.
            return decoder.disassemble(at) == null;
        } catch (Exception e) {
            // too few bytes left, or a context the language cannot decode under: not a word it lacks
            return false;
        }
    }

    private InstructionAlignment alignment() {
        if (alignment == null) {
            alignment = InstructionAlignment.of(program);
        }
        return alignment;
    }

    // Fill decodes under a wider language as readily as code does, so a place holding it is no witness for any.
    private boolean isFill(Address place) {
        byte[] bytes = new byte[PLACE_BYTES];
        try {
            if (program.getMemory().getBytes(place, bytes) != PLACE_BYTES) {
                return false;
            }
        } catch (MemoryAccessException e) {
            return false;
        }
        for (byte b : bytes) {
            if (b != bytes[0]) {
                return false;
            }
        }
        return true;
    }

    FlowGapsResult result(List<Language> named) throws Exception {
        List<Address> witnesses = new ArrayList<>(undecodable.size());
        for (Address place : undecodable) {
            if (!isFill(place)) {
                witnesses.add(place);
            }
        }
        List<Address> tried = ContextDecoding.triedOf(program, witnesses);
        return new FlowGapsResult(true, "", jumps.tally(), callSites.tally(), unattributedCallRefs,
                lowest(undecodable), undecodable.size() - witnesses.size(),
                VariantDecoding.decodedBy(program, witnesses, named), ContextDecoding.decodedUnder(program, tried),
                lowest(intoInstruction), misaligned.tally(), alignment().width(), noFunction.tally(), tried.size(),
                outsideFunctions.instructions, outsideFunctions.tally());
    }

    private static Tally lowest(TreeSet<Address> places) {
        return new Tally(places.size(), places.stream().limit(SAMPLES).map(Address::toString).toList());
    }

    /** A count, and the lowest addresses counted. */
    private static final class Lowest {
        private final TreeSet<Address> samples = new TreeSet<>();
        private int count;

        void add(Address at) {
            count++;
            samples.add(at);
            if (samples.size() > SAMPLES) {
                samples.pollLast();
            }
        }

        Tally tally() {
            return new Tally(count, samples.stream().map(Address::toString).toList());
        }
    }

    /** The runs that instructions one after another make: how many, and the starts of the longest. */
    private static final class Runs {
        private record Run(Address start, int instructions) {
        }

        // The longest, where every other count samples its lowest: those can all be padding, with a routine above them unseen.
        private final TreeSet<Run> longest =
                new TreeSet<>(Comparator.comparingInt(Run::instructions).reversed().thenComparing(Run::start));
        private int instructions;
        private int count;
        private Address start;
        private Address end;
        private int length;

        /** Adds the next instruction in address order; one that starts right after the last goes on its run. */
        void add(Instruction instruction) {
            Address at = instruction.getMinAddress();
            if (end == null || !end.isSuccessor(at)) {
                close();
                start = at;
            }
            end = instruction.getMaxAddress();
            length++;
            instructions++;
        }

        private void close() {
            if (length == 0) {
                return;
            }
            count++;
            longest.add(new Run(start, length));
            if (longest.size() > SAMPLES) {
                longest.pollLast();
            }
            length = 0;
        }

        Tally tally() {
            close();
            return new Tally(count, longest.stream().map(run -> run.start().toString()).toList());
        }
    }
}
