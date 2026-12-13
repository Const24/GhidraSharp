package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.services.Analyzer;
import ghidra.framework.options.Options;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.classfinder.ClassSearcher;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.AnalyzerOutcome;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.MemoryRange;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** The steps of an import that decide what analysis gets told. A refusal throws, and refuses the whole import. */
final class ImportPlanSteps {

    static final String ANALYZER_SET = "set";
    static final String ANALYZER_NOT_APPLICABLE = "not_applicable";

    private ImportPlanSteps() {
    }

    private record PlannedRange(MemoryRange stated, Address start, Address end) {
    }

    /** Runs inside the import's placement transaction, after the rebase, since a plan's addresses are where the image runs. */
    static void applyMemoryPlan(Program p, List<MemoryRange> plan, List<String> warnings) throws Exception {
        List<PlannedRange> ranges = new ArrayList<>();
        for (MemoryRange range : plan) {
            ranges.add(locate(p, range));
        }
        ranges.sort(Comparator.comparing(PlannedRange::start));
        for (int i = 1; i < ranges.size(); i++) {
            PlannedRange before = ranges.get(i - 1);
            if (before.end().compareTo(ranges.get(i).start()) >= 0) {
                throw refused(ranges.get(i).stated(), "overlaps '" + before.stated().name() + "'");
            }
        }
        for (PlannedRange range : ranges) {
            apply(p, range);
            // All-ones fill reads as a pointer into such a block, and analysis types it as one.
            if (range.end().equals(range.end().getAddressSpace().getMaxAddress())) {
                warnings.add("memoryPlan entry '" + range.stated().name() + "' maps the last address of its space, "
                        + "so erased fill reads as a pointer to it; ending it a few bytes short stops that");
            }
        }
    }

    private static PlannedRange locate(Program p, MemoryRange range) {
        if (range.name() == null || range.name().isBlank()) {
            throw new IllegalArgumentException("a memoryPlan entry needs a name");
        }
        if (range.size() <= 0) {
            throw refused(range, "size must be above zero");
        }
        permissions(range);
        Address start = GhidraLibraryEngine.parseAddressIn(p, range.start());
        if (start == null) {
            throw refused(range, "bad start: " + range.start());
        }
        try {
            return new PlannedRange(range, start, start.addNoWrap(range.size() - 1));
        } catch (AddressOverflowException e) {
            throw refused(range, "runs past the end of its address space");
        }
    }

    private static void apply(Program p, PlannedRange range) throws Exception {
        Memory memory = p.getMemory();
        MemoryRange stated = range.stated();
        MemoryBlock block;
        if (!memory.intersects(range.start(), range.end())) {
            block = stated.fileOffset() == null
                    ? memory.createUninitializedBlock(stated.name(), range.start(), stated.size(), false)
                    : memory.createInitializedBlock(
                            stated.name(), range.start(), soleFileBytes(memory, stated), stated.fileOffset(), stated.size(), false);
        } else {
            block = carve(memory, range);
            block.setName(stated.name());
        }
        boolean[] rwx = permissions(stated);
        block.setPermissions(rwx[0], rwx[1], rwx[2]);
        // Only ever set: a carved range starts out not volatile, and a plan cannot name a block it did not make.
        if (stated.isVolatile()) {
            block.setVolatile(true);
        }
    }

    // A range the file already backs: splitting is what lets a permission hold exactly there and nowhere else.
    private static MemoryBlock carve(Memory memory, PlannedRange range) throws Exception {
        MemoryRange stated = range.stated();
        MemoryBlock holder = memory.getBlock(range.start());
        var source = holder == null
                ? null
                : holder.getSourceInfos().stream()
                        .filter(info -> info.getFileBytes().isPresent()
                                && info.contains(range.start()) && info.contains(range.end()))
                        .findFirst().orElse(null);
        if (source == null) {
            throw refused(stated, "is partly mapped by something other than one run of file bytes");
        }
        long offsetThere = source.getFileBytesOffset(range.start());
        if (stated.fileOffset() != null && stated.fileOffset() != offsetThere) {
            throw refused(stated, "states file offset 0x" + Long.toHexString(stated.fileOffset())
                    + ", and the image has offset 0x" + Long.toHexString(offsetThere) + " at " + range.start());
        }
        if (!range.start().equals(holder.getStart())) {
            memory.split(holder, range.start());
        }
        MemoryBlock carved = memory.getBlock(range.start());
        if (!range.end().equals(carved.getEnd())) {
            memory.split(carved, range.end().next());
        }
        return memory.getBlock(range.start());
    }

    private static FileBytes soleFileBytes(Memory memory, MemoryRange stated) {
        List<FileBytes> all = memory.getAllFileBytes();
        if (all.size() != 1) {
            throw refused(stated, "names a file offset, and this program holds " + all.size() + " files");
        }
        FileBytes file = all.get(0);
        if (Long.compareUnsigned(stated.fileOffset(), file.getSize()) >= 0
                || stated.size() > file.getSize() - stated.fileOffset()) {
            throw refused(stated, "runs past the end of the file, which has 0x" + Long.toHexString(file.getSize()) + " bytes");
        }
        return file;
    }

    // Stated on every entry and never defaulted: read-only changes what decompiled code says, so it has to be a claim.
    private static boolean[] permissions(MemoryRange range) {
        String text = range.permissions() == null ? "" : range.permissions();
        if (!text.matches("r?w?x?") || text.isEmpty()) {
            throw refused(range, "permissions must be some of r, w and x in that order, not '" + text + "'");
        }
        return new boolean[] {text.contains("r"), text.contains("w"), text.contains("x")};
    }

    private static IllegalArgumentException refused(MemoryRange range, String why) {
        return new IllegalArgumentException("memoryPlan entry '" + range.name() + "' " + why);
    }

    /**
     * Ghidra's options take any name, read it back and tell no analyzer, so a misspelled one would pass as set. The
     * check has to be against what is registered.
     */
    static List<AnalyzerOutcome> setAnalyzerOptions(Program p, Map<String, Boolean> wanted) {
        if (wanted.isEmpty()) {
            return List.of();
        }
        Map<String, Analyzer> registered = new TreeMap<>();
        for (Analyzer analyzer : ClassSearcher.getInstances(Analyzer.class)) {
            registered.put(analyzer.getName(), analyzer);
        }
        List<String> unknown = wanted.keySet().stream().filter(name -> !registered.containsKey(name)).sorted().toList();
        if (!unknown.isEmpty()) {
            throw new IllegalArgumentException(
                    "unknown analyzer " + unknown + "; registered: " + String.join(", ", registered.keySet()));
        }
        List<AnalyzerOutcome> outcomes = new ArrayList<>();
        Options options = p.getOptions(Program.ANALYSIS_PROPERTIES);
        int tx = p.startTransaction("Analyzer options");
        try {
            for (Map.Entry<String, Boolean> setting : new TreeMap<>(wanted).entrySet()) {
                if (!registered.get(setting.getKey()).canAnalyze(p)) {
                    outcomes.add(new AnalyzerOutcome(setting.getKey(), setting.getValue(), ANALYZER_NOT_APPLICABLE));
                    continue;
                }
                options.setBoolean(setting.getKey(), setting.getValue());
                outcomes.add(new AnalyzerOutcome(setting.getKey(), setting.getValue(), ANALYZER_SET));
            }
        } finally {
            p.endTransaction(tx, true);
        }
        requireInEffect(p, outcomes);
        return outcomes;
    }

    /** Analysis registers its options afresh as it starts, so what it ran with is only known by asking again. */
    static void requireInEffect(Program p, List<AnalyzerOutcome> outcomes) {
        Options options = p.getOptions(Program.ANALYSIS_PROPERTIES);
        for (AnalyzerOutcome outcome : outcomes) {
            if (ANALYZER_SET.equals(outcome.status())
                    && options.getBoolean(outcome.name(), !outcome.enabled()) != outcome.enabled()) {
                throw new IllegalStateException("analyzer option '" + outcome.name() + "' did not hold");
            }
        }
    }
}
