package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.FlowGapsResult;

/** Counts what the call and flow records of a program cannot show. Counts only: none of them says the rest is complete. */
final class FlowGapCounter {

    private final Program program;
    private int unresolvedComputedJumps;
    private int unresolvedCallSites;
    private int unattributedCallRefs;

    FlowGapCounter(Program program) {
        this.program = program;
    }

    void countWholeProgram() {
        for (Instruction instruction : program.getListing().getInstructions(true)) {
            countUnresolved(instruction);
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
        for (Instruction instruction : program.getListing().getInstructions(function.getBody(), true)) {
            countUnresolved(instruction);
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

    FlowGapsResult result() {
        return new FlowGapsResult(true, "", unresolvedComputedJumps, unresolvedCallSites, unattributedCallRefs);
    }
}
