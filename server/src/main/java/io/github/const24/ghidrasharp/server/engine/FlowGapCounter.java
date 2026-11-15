package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.FlowGapsResult;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

/** Counts what the call and flow records of a program cannot show. Counts only: none of them says the rest is complete. */
final class FlowGapCounter {

    private static final int SAMPLES = 10;

    private final Program program;
    private final Listing listing;
    private final PseudoDisassembler decoder;
    private final TreeSet<Address> undecodable = new TreeSet<>();
    private final TreeSet<Address> looked = new TreeSet<>();
    private int unresolvedComputedJumps;
    private int unresolvedCallSites;
    private int unattributedCallRefs;

    FlowGapCounter(Program program) {
        this.program = program;
        this.listing = program.getListing();
        this.decoder = new PseudoDisassembler(program);
    }

    void countWholeProgram() {
        for (Instruction instruction : listing.getInstructions(true)) {
            countUnresolved(instruction);
            noteUndecodableOnward(instruction);
            if (instruction.getFlowType().isCall()
                    && program.getFunctionManager().getFunctionContaining(instruction.getMinAddress()) == null) {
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
            countUnresolved(instruction);
            noteUndecodableOnward(instruction);
        }
        for (Reference reference : program.getReferenceManager().getReferencesTo(function.getEntryPoint())) {
            if (reference.getReferenceType().isCall()
                    && program.getFunctionManager().getFunctionContaining(reference.getFromAddress()) == null) {
                unattributedCallRefs++;
            }
        }
    }

    private void countUnresolved(Instruction instruction) {
        FlowType flow = instruction.getFlowType();
        if (!flow.isComputed() || instruction.getFlows().length > 0) {
            return;
        }
        if (flow.isCall()) {
            unresolvedCallSites++;
        } else if (flow.isJump()) {
            unresolvedComputedJumps++;
        }
    }

    // Where the flow goes on, by a fall-through, a jump or a call, and no instruction stands. Only a place whose bytes
    // decode to nothing is counted: data there, an address inside an instruction, or no bytes is another story, which the
    // Error bookmark decoding left tells, and bytes that do decode were left for some other reason.
    private void noteUndecodableOnward(Instruction instruction) {
        List<Address> onward = new ArrayList<>(2);
        // A delay slot's fall-through is the branch's to state.
        if (!instruction.isInDelaySlot() && instruction.getFallThrough() != null) {
            onward.add(instruction.getFallThrough());
        }
        for (Address to : instruction.getFlows()) {
            onward.add(to);
        }
        for (Address to : onward) {
            if (listing.getInstructionAt(to) == null && looked.add(to) && decodesToNothing(to)) {
                undecodable.add(to);
            }
        }
    }

    private boolean decodesToNothing(Address at) {
        MemoryBlock block = program.getMemory().getBlock(at);
        if (block == null || !block.isInitialized() || listing.getInstructionContaining(at) != null) {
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

    FlowGapsResult result() throws Exception {
        List<String> samples = undecodable.stream().limit(SAMPLES).map(Address::toString).toList();
        return new FlowGapsResult(true, "", unresolvedComputedJumps, unresolvedCallSites, unattributedCallRefs,
                undecodable.size(), samples, VariantDecoding.decodedBy(program, undecodable));
    }
}
