package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.task.TaskMonitor;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.UndefinedCodeResult;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.UndefinedCodeRun;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Runs of bytes the listing holds as nothing, in initialized executable memory, that read as instructions from their
 * start to one that ends a flow. A lead: on a dense instruction set data reads that way too.
 */
final class UndefinedCodeSweep {

    static final int DEFAULT_FLOOR = 3;
    static final int DEFAULT_RUNS = 100;
    static final int MAX_RUNS = 1000;
    // A run longer than this is not one routine, and a walk that never meets an end has to stop somewhere.
    static final int LONGEST_RUN = 4096;
    // Instructions read in one call: what bounds a sweep of megabytes of data that all decodes.
    static final long BUDGET = 2_000_000;
    private static final int DOOMED_AT_MOST = 1 << 20;

    private final Memory memory;
    private final InstructionDecoder.Under reader;
    private final int floor;
    // Places a failed walk passed as instruction starts: a walk from one meets the same end, with fewer before it.
    private final Set<Long> doomed = new HashSet<>();
    private long read;

    private UndefinedCodeSweep(Program program, int floor) {
        this.memory = program.getMemory();
        this.reader = InstructionDecoder.under(program, program.getLanguage());
        this.floor = floor;
    }

    /** The initialized bytes of blocks a program may execute. */
    static AddressSet executable(Program program) {
        AddressSet out = new AddressSet();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            if (block.isInitialized() && block.isExecute()) {
                out.add(block.getStart(), block.getEnd());
            }
        }
        return out;
    }

    /**
     * The runs of a range in address order, at most {@code limit} of them as rows, and how many the sweep found from
     * the range's start to where it ended: at the end of the range, at the first run past a full page when it does not
     * count them all, or where it has read as much as one call reads.
     */
    static UndefinedCodeResult sweep(Program program, AddressSetView range, int floor, int limit, boolean countAll) throws Exception {
        UndefinedCodeSweep sweep = new UndefinedCodeSweep(program, floor);
        AddressSetView undefined = program.getListing()
                .getUndefinedRanges(executable(program).intersect(range), true, TaskMonitor.DUMMY);
        InstructionAlignment alignment = InstructionAlignment.of(program);
        List<UndefinedCodeRun> rows = new ArrayList<>();
        int total = 0;
        String nextStart = "";
        for (AddressRange span : undefined.getAddressRanges(true)) {
            Address last = span.getMaxAddress();
            boolean aligned = span.getMinAddress().getAddressSpace().getAddressableUnitSize() == 1;
            // Where addresses count words, a word is the least a walk moves by, and the alignment measured is of bytes.
            int unit = aligned ? alignment.width() : span.getMinAddress().getAddressSpace().getAddressableUnitSize();
            Address at = aligned ? atOrNull(alignment, span.getMinAddress()) : span.getMinAddress();
            ConstantFill fill = new ConstantFill(sweep.memory);
            while (at != null && at.compareTo(last) <= 0) {
                if (sweep.read >= BUDGET) {
                    // Where the sweep stopped is not where the next page starts once it met a run past a full page: said
                    // as one, the first run off the page passed for the end of a count that ran megabytes past it.
                    String here = at.toString();
                    return new UndefinedCodeResult(true, "", rows, nextStart.isEmpty() ? here : nextStart, total, false, here);
                }
                UndefinedCodeRun run = fill.at(at, unit) || sweep.doomed.remove(at.getOffset()) ? null : sweep.runFrom(at, last);
                if (run == null) {
                    at = step(at, unit);
                    continue;
                }
                if (rows.size() < limit) {
                    rows.add(run);
                } else if (nextStart.isEmpty()) {
                    nextStart = run.address();
                    if (!countAll) {
                        // A page costs what its runs and the next cost to find, the call's budget at most: counting on took
                        // every page to the call's budget.
                        return new UndefinedCodeResult(true, "", rows, nextStart, total, false, nextStart);
                    }
                }
                total++;
                at = step(at, run.length());
                if (at != null && aligned) {
                    at = atOrNull(alignment, at);
                }
            }
        }
        return new UndefinedCodeResult(true, "", rows, nextStart, total, true, "");
    }

    private static Address atOrNull(InstructionAlignment alignment, Address at) {
        try {
            return alignment.atOrAbove(at);
        } catch (AddressOverflowException e) {
            return null;
        }
    }

    static Address step(Address at, long by) {
        try {
            return at.addNoWrap(by);
        } catch (AddressOverflowException e) {
            return null;
        }
    }

    // The instructions from a place to the first that ends a flow, its delay slots with it; null when the bytes stop
    // decoding first, leave the undefined bytes, or hold fewer instructions than the floor.
    private UndefinedCodeRun runFrom(Address start, Address last) {
        List<Long> starts = new ArrayList<>();
        Address at = start;
        int count = 0;
        while (at != null && count < LONGEST_RUN) {
            Instruction instruction = within(at, last, false);
            if (instruction == null) {
                break;
            }
            starts.add(at.getOffset());
            count++;
            FlowType flow = instruction.getFlowType();
            Address next = step(at, instruction.getLength());
            boolean whole = true;
            for (int slots = instruction.getDelaySlotDepth(); slots > 0; slots--) {
                Instruction slot = next == null ? null : within(next, last, true);
                if (slot == null) {
                    whole = false;
                    break;
                }
                count++;
                next = step(next, slot.getLength());
            }
            if (!whole) {
                break;
            }
            if (!flow.hasFallthrough()) {
                if (count < floor) {
                    break;
                }
                long length = next == null ? last.subtract(start) + 1 : next.subtract(start);
                return new UndefinedCodeRun(start.toString(), length, count, endOf(flow));
            }
            at = next;
        }
        if (doomed.size() > DOOMED_AT_MOST) {
            doomed.clear();
        }
        // The start itself is behind the sweep by now.
        doomed.addAll(starts.subList(Math.min(1, starts.size()), starts.size()));
        return null;
    }

    private Instruction within(Address at, Address last, boolean inDelaySlot) {
        if (at.compareTo(last) > 0) {
            return null;
        }
        read++;
        Instruction instruction = reader.read(at, inDelaySlot);
        if (instruction == null || last.subtract(at) < instruction.getLength() - 1) {
            return null;
        }
        return instruction;
    }

    private static String endOf(FlowType flow) {
        if (flow.isCall()) {
            return "call";
        }
        if (flow.isJump()) {
            return flow.isComputed() ? "computed_jump" : "jump";
        }
        return "return";
    }

    /**
     * Fill, one value repeated: it begins where 16 bytes are equal, and goes on while the bytes are that value, so its
     * last bytes are not read as the head of an instruction.
     */
    static final class ConstantFill {
        private final Memory memory;
        private final byte[] place = new byte[FlowGapCounter.PLACE_BYTES];
        private boolean inFill;
        private byte value;

        ConstantFill(Memory memory) {
            this.memory = memory;
        }

        /** Whether the bytes at an address, a unit of them, are fill; ask in address order. */
        boolean at(Address at, int unit) {
            int got;
            try {
                got = memory.getBytes(at, place);
            } catch (MemoryAccessException e) {
                inFill = false;
                return false;
            }
            if (inFill && got >= unit && same(unit, value)) {
                return true;
            }
            inFill = got == place.length && same(place.length, place[0]);
            value = place[0];
            return inFill;
        }

        private boolean same(int count, byte as) {
            for (int i = 0; i < count; i++) {
                if (place[i] != as) {
                    return false;
                }
            }
            return true;
        }
    }
}
