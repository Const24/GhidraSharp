package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.CensusLoad;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.CensusMnemonic;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.CensusResult;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.CensusValueRange;
import io.github.const24.ghidrasharp.server.engine.UndefinedCodeSweep.ConstantFill;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What the instructions of a range are, counted on the server: by mnemonic, the ones only another language reads, and
 * the values loaded from addresses the instructions fix.
 */
final class InstructionCensus {

    static final String LISTING = "listing";
    static final String BYTES = "bytes";
    static final int DEFAULT_ROWS = 100;
    static final int MAX_ROWS = 1000;
    static final int DEFAULT_VALUE_BITS = 16;
    // Instructions and skipped places one call reads; next_start says where it stopped.
    static final long BUDGET = 2_000_000;
    private static final int ADDRESS_SAMPLES = 5;
    private static final int LOAD_SAMPLES = 3;
    private static final int WIDEST_VALUE = 8;

    private static final class Tally {
        long count;
        final List<String> lowest = new ArrayList<>(ADDRESS_SAMPLES);
    }

    private static final class Bucket {
        long loads;
        final List<CensusLoad> samples = new ArrayList<>(LOAD_SAMPLES);
    }

    private final Program program;
    private final Memory memory;
    private final Language language;
    private final boolean own;
    private final int valueBits;
    private final InstructionDecoder.Under ownReader;
    private final InstructionDecoder.Under reader;

    private final Map<String, Tally> mnemonics = new HashMap<>();
    private final Map<String, Tally> variantOnly = new HashMap<>();
    private final Map<Long, Bucket> values = new HashMap<>();
    private long instructions;
    private long instructionBytes;
    private long undecodableBytes;
    private long fillBytes;
    private long dataBytes;
    private long misaligned;
    private long variantOnlyInstructions;
    private long loads;
    private long loadsWithoutBytes;
    private long steps;

    private InstructionCensus(Program program, Language language, int valueBits) {
        this.program = program;
        this.memory = program.getMemory();
        this.language = language;
        this.own = language.getLanguageID().equals(program.getLanguageID());
        this.valueBits = valueBits;
        this.ownReader = InstructionDecoder.under(program, program.getLanguage());
        this.reader = own ? ownReader : InstructionDecoder.under(program, language);
    }

    // An address an instruction fixes and reads: place is the varnode's own, and null where a LOAD went through a constant.
    private record FixedRead(Address place, long offset, int size) {
    }

    /** Every instruction the listing holds in a range, but the ones off the alignment the rest keep, counted apart. */
    static CensusResult ofListing(Program program, AddressSetView range, int valueBits, int rows) {
        InstructionCensus census = new InstructionCensus(program, program.getLanguage(), valueBits);
        InstructionAlignment alignment = InstructionAlignment.of(program);
        String nextStart = "";
        for (Instruction instruction : program.getListing().getInstructions(range, true)) {
            if (census.steps++ >= BUDGET) {
                nextStart = instruction.getMinAddress().toString();
                break;
            }
            if (alignment.isOff(instruction.getMinAddress())) {
                census.misaligned++;
                continue;
            }
            census.count(instruction, instruction.getMinAddress(), instruction.isInDelaySlot());
        }
        return census.result(LISTING, alignment.width(), rows, nextStart);
    }

    /**
     * Every initialized executable byte of a range that the listing does not hold as data, read as instructions under a
     * language from the start of each run of them: fill is passed over, and a place that reads as nothing is stepped past.
     */
    static CensusResult ofBytes(Program program, AddressSetView range, Language language, int valueBits, int rows) {
        InstructionCensus census = new InstructionCensus(program, language, valueBits);
        AddressSet walked = UndefinedCodeSweep.executable(program).intersect(range);
        for (Data data : program.getListing().getDefinedData(new AddressSet(walked), true)) {
            AddressSet held = walked.intersectRange(data.getMinAddress(), data.getMaxAddress());
            census.dataBytes += held.getNumAddresses();
            walked.delete(held);
        }
        InstructionAlignment alignment = InstructionAlignment.of(program);
        // The alignment the program's instructions keep is its processor's; a language of another has its own.
        boolean measured = language.getProcessor().equals(program.getLanguage().getProcessor());
        int declared = Math.max(1, language.getInstructionAlignment());
        InstructionDecoder.Under reader = census.reader;
        String nextStart = "";
        int unitSaid = measured ? Math.max(alignment.width(), declared) : declared;
        outer:
        for (AddressRange span : walked.getAddressRanges(true)) {
            Address last = span.getMaxAddress();
            int word = span.getMinAddress().getAddressSpace().getAddressableUnitSize();
            int unit = word != 1 ? word : unitSaid;
            Address at = span.getMinAddress();
            if (word == 1 && measured && alignment.width() >= declared) {
                try {
                    at = alignment.atOrAbove(at);
                } catch (ghidra.program.model.address.AddressOverflowException e) {
                    continue;
                }
            }
            ConstantFill fill = new ConstantFill(census.memory);
            int slots = 0;
            while (at != null && at.compareTo(last) <= 0) {
                if (census.steps++ >= BUDGET) {
                    nextStart = at.toString();
                    break outer;
                }
                long left = last.subtract(at) + 1;
                if (fill.at(at, unit)) {
                    census.fillBytes += Math.min(unit, left);
                    slots = 0;
                    at = UndefinedCodeSweep.step(at, unit);
                    continue;
                }
                Instruction instruction = reader.read(at, slots > 0);
                if (instruction == null || instruction.getLength() > left) {
                    census.undecodableBytes += Math.min(unit, left);
                    slots = 0;
                    at = UndefinedCodeSweep.step(at, unit);
                    continue;
                }
                census.count(instruction, at, slots > 0);
                slots = slots > 0 ? slots - 1 : instruction.getDelaySlotDepth();
                at = UndefinedCodeSweep.step(at, instruction.getLength());
            }
        }
        return census.result(BYTES, unitSaid, rows, nextStart);
    }

    private void count(Instruction instruction, Address at, boolean inDelaySlot) {
        instructions++;
        instructionBytes += instruction.getLength();
        String mnemonic = instruction.getMnemonicString();
        // The listing marks an instruction in a delay slot with an underscore, and it is the same instruction.
        if (inDelaySlot && mnemonic.startsWith("_")) {
            mnemonic = mnemonic.substring(1);
        }
        add(mnemonics, mnemonic, at);
        if (!own && ownReader.read(at, inDelaySlot) == null) {
            variantOnlyInstructions++;
            add(variantOnly, mnemonic, at);
        }
        countLoads(instruction, at);
    }

    private static void add(Map<String, Tally> into, String mnemonic, Address at) {
        Tally tally = into.computeIfAbsent(mnemonic, key -> new Tally());
        tally.count++;
        if (tally.lowest.size() < ADDRESS_SAMPLES) {
            tally.lowest.add(at.toString());
        }
    }

    private void countLoads(Instruction instruction, Address at) {
        Map<Long, FixedRead> reads = fixedReads(instruction);
        // An instruction with delay slots carries their operations among its own, and a slot is counted where it stands.
        Address next = at;
        Instruction before = instruction;
        for (int slots = instruction.getDelaySlotDepth(); slots > 0 && !reads.isEmpty(); slots--) {
            next = UndefinedCodeSweep.step(next, before.getLength());
            Instruction slot = next == null ? null : reader.read(next, true);
            if (slot == null) {
                break;
            }
            reads.keySet().removeAll(fixedReads(slot).keySet());
            before = slot;
        }
        for (FixedRead read : reads.values()) {
            load(at, read);
        }
    }

    // The reads from an address the instruction fixes: a LOAD through a constant, one a temporary carries there or the
    // operand itself, or an input that is a place in memory. A branch names its destination that way too, and reads
    // nothing there.
    private static Map<Long, FixedRead> fixedReads(Instruction instruction) {
        Map<Long, FixedRead> reads = new LinkedHashMap<>();
        PcodeOp[] ops;
        try {
            ops = instruction.getPcode();
        } catch (Exception e) {
            return reads;
        }
        Map<Long, Long> constants = new HashMap<>();
        for (PcodeOp op : ops) {
            int code = op.getOpcode();
            Varnode output = op.getOutput();
            if (code == PcodeOp.LOAD) {
                Long pointer = constantOf(constants, op.getInput(1));
                if (pointer != null && output != null) {
                    reads.putIfAbsent(pointer, new FixedRead(null, pointer, output.getSize()));
                }
            } else if (code != PcodeOp.BRANCH && code != PcodeOp.CBRANCH && code != PcodeOp.CALL) {
                for (Varnode input : op.getInputs()) {
                    if (input.isAddress() && input.getAddress().isMemoryAddress()) {
                        reads.putIfAbsent(input.getOffset(), new FixedRead(input.getAddress(), input.getOffset(), input.getSize()));
                    }
                }
            }
            if (output != null && output.isUnique()) {
                Long value = switch (code) {
                    case PcodeOp.COPY -> constantOf(constants, op.getInput(0));
                    case PcodeOp.INT_ADD -> sum(constantOf(constants, op.getInput(0)), constantOf(constants, op.getInput(1)), output.getSize());
                    default -> null;
                };
                if (value == null) {
                    constants.remove(output.getOffset());
                } else {
                    constants.put(output.getOffset(), value);
                }
            }
        }
        return reads;
    }

    private static Long constantOf(Map<Long, Long> constants, Varnode node) {
        return node.isConstant() ? Long.valueOf(node.getOffset()) : node.isUnique() ? constants.get(node.getOffset()) : null;
    }

    private static Long sum(Long left, Long right, int size) {
        if (left == null || right == null) {
            return null;
        }
        long value = left + right;
        return size >= Long.BYTES ? value : value & ((1L << (size * Byte.SIZE)) - 1);
    }

    private void load(Address at, FixedRead read) {
        loads++;
        int size = read.size();
        Address from;
        byte[] bytes = new byte[Math.max(0, Math.min(size, WIDEST_VALUE))];
        try {
            // A LOAD counts in the units its space addresses by; under another language the place is in that language's
            // space, and the bytes are the program's at the same offset.
            var space = program.getAddressFactory().getDefaultAddressSpace();
            from = read.place() == null
                    ? space.getAddress(read.offset(), true)
                    : own ? read.place() : space.getAddress(read.offset());
            if (size < 1 || size > WIDEST_VALUE || memory.getBytes(from, bytes) != bytes.length) {
                loadsWithoutBytes++;
                return;
            }
        } catch (Exception e) {
            loadsWithoutBytes++;
            return;
        }
        long value = 0;
        for (int i = 0; i < bytes.length; i++) {
            int b = bytes[language.isBigEndian() ? i : bytes.length - 1 - i] & 0xFF;
            value = (value << 8) | b;
        }
        Bucket bucket = values.computeIfAbsent(valueBits >= Long.SIZE ? 0 : value >>> valueBits, key -> new Bucket());
        bucket.loads++;
        if (bucket.samples.size() < LOAD_SAMPLES) {
            bucket.samples.add(new CensusLoad(at.toString(), from.toString(), value, bytes.length));
        }
    }

    private CensusResult result(String walk, int alignment, int rows, String nextStart) {
        Comparator<Map.Entry<String, Tally>> mostFirst =
                Comparator.<Map.Entry<String, Tally>>comparingLong(entry -> -entry.getValue().count).thenComparing(Map.Entry::getKey);
        List<CensusMnemonic> byMnemonic = mnemonics.entrySet().stream().sorted(mostFirst).limit(rows)
                .map(entry -> new CensusMnemonic(entry.getKey(), entry.getValue().count, List.of())).toList();
        List<CensusMnemonic> onlyVariant = variantOnly.entrySet().stream().sorted(mostFirst).limit(rows)
                .map(entry -> new CensusMnemonic(entry.getKey(), entry.getValue().count, entry.getValue().lowest)).toList();
        List<CensusValueRange> ranges = values.entrySet().stream()
                .sorted(Comparator.<Map.Entry<Long, Bucket>>comparingLong(entry -> -entry.getValue().loads)
                        .thenComparing(Map.Entry::getKey, Long::compareUnsigned))
                .limit(rows)
                .map(entry -> {
                    long start = valueBits >= Long.SIZE ? 0 : entry.getKey() << valueBits;
                    long end = valueBits >= Long.SIZE ? -1L : start | ((1L << valueBits) - 1);
                    return new CensusValueRange(start, end, entry.getValue().loads, entry.getValue().samples);
                }).toList();
        return new CensusResult(true, "", language.getLanguageID().getIdAsString(), walk, alignment, instructions, instructionBytes,
                undecodableBytes, fillBytes, dataBytes, misaligned, mnemonics.size(), byMnemonic, variantOnlyInstructions,
                variantOnly.size(), onlyVariant, loads, loadsWithoutBytes, values.size(), ranges, nextStart);
    }
}
