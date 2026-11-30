package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.plugin.processors.generic.MemoryBlockDefinition;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.AddressLabelInfo;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.InvalidAddressException;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DisplacedBlock;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DisplacedEntryPoint;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What a processor's definition places in every program of its language: memory blocks such as its peripheral
 * registers, and labels in them. They are the processor's addresses, whatever base an image runs at.
 */
final class ProcessorDefaults {

    private ProcessorDefaults() {
    }

    /**
     * Takes a raw image to its base and leaves the processor's blocks, labels and entry points where the processor has
     * them, as Ghidra's own raw load at that base does. Runs inside the placement transaction, before anything is
     * decoded.
     *
     * <p>Ghidra's setImageBase moves every address of the default space, and the raw loader has by then made the
     * processor's blocks and labels around an image at 0. So they are taken out before the move and made again after
     * it by the loader's own rules, which is what the loader would have made around an image already at its base.
     */
    static void rebaseRawImage(Program p, Address base, List<String> warnings) throws Exception {
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        if (!base.getAddressSpace().equals(space) || base.getOffset() == 0) {
            p.setImageBase(base, true);
            return;
        }
        remove(p, space);
        p.setImageBase(base, true);
        make(p, space, warnings);
    }

    private static void remove(Program p, AddressSpace space) throws Exception {
        Language language = p.getLanguage();
        SymbolTable symbols = p.getSymbolTable();
        for (AddressLabelInfo info : language.getDefaultSymbols()) {
            Address at = info.getAddress();
            Symbol symbol = at.getAddressSpace().equals(space) ? symbols.getGlobalSymbol(info.getLabel(), at) : null;
            if (symbol == null || symbol.getSource() != SourceType.IMPORTED) {
                continue;
            }
            symbol.delete();
            if (info.getDescription() != null && info.getDescription().equals(p.getListing().getComment(CommentType.EOL, at))) {
                p.getListing().setComment(at, CommentType.EOL, null);
            }
            if (info.isEntry()) {
                symbols.removeExternalEntryPoint(at);
            }
        }
        Memory memory = p.getMemory();
        for (MemoryBlockDefinition definition : language.getDefaultMemoryBlocks()) {
            MemoryBlock block = processorBlock(memory, definition);
            if (block != null && block.getStart().getAddressSpace().equals(space)) {
                memory.removeBlock(block, TaskMonitor.DUMMY);
            }
        }
    }

    // AbstractProgramLoader's createDefaultMemoryBlocks and applyProcessorLabels, under the options a load with none
    // stated runs with: every label is applied, and one outside the processor's blocks is pinned.
    private static void make(Program p, AddressSpace space, List<String> warnings) throws Exception {
        Language language = p.getLanguage();
        Memory memory = p.getMemory();
        AddressSet processorBlocks = new AddressSet();
        for (MemoryBlockDefinition definition : language.getDefaultMemoryBlocks()) {
            MemoryBlock block = processorBlock(memory, definition);
            if (block == null) {
                try {
                    block = definition.createBlock(p);
                } catch (MemoryConflictException e) {
                    warnings.add("the processor's block " + definition.getBlockName()
                            + " is not made: the image lies at its address");
                    continue;
                } catch (AddressOverflowException | InvalidAddressException e) {
                    warnings.add("the processor's block " + definition.getBlockName() + " is not made: " + e.getMessage());
                    continue;
                }
            }
            processorBlocks.add(block.getAddressRange());
        }
        SymbolTable symbols = p.getSymbolTable();
        for (Register register : language.getRegisters()) {
            Address at = register.getAddress();
            if (at.isMemoryAddress() && at.getAddressSpace().equals(space) && symbols.getGlobalSymbol(register.getName(), at) == null) {
                label(p, register.getName(), at, null, false, true, true);
            }
        }
        for (AddressLabelInfo info : language.getDefaultSymbols()) {
            Address at = info.getAddress();
            if (at.getAddressSpace().equals(space) && symbols.getGlobalSymbol(info.getLabel(), at) == null) {
                label(p, info.getLabel(), at, info.getDescription(), info.isEntry(), info.isPrimary(), !processorBlocks.contains(at));
            }
        }
    }

    private static void label(Program p, String name, Address at, String comment, boolean entry, boolean primary, boolean pinned) {
        try {
            SymbolTable symbols = p.getSymbolTable();
            Symbol symbol = symbols.createLabel(at, name, p.getGlobalNamespace(), SourceType.IMPORTED);
            if (comment != null) {
                p.getListing().setComment(at, CommentType.EOL, comment);
            }
            if (entry) {
                symbols.addExternalEntryPoint(at);
            }
            if (primary) {
                symbol.setPrimary();
            }
            if (pinned) {
                symbol.setPinned(true);
            }
        } catch (InvalidInputException e) {
            // A name Ghidra does not take as a label: the loader leaves such a one out too.
        }
    }

    // The loader names the image's own block "ram", and a definition may use that name: only a block with no file
    // bytes is the processor's.
    private static MemoryBlock processorBlock(Memory memory, MemoryBlockDefinition definition) {
        MemoryBlock block = memory.getBlock(definition.getBlockName());
        return block == null || GhidraLibraryEngine.holdsFileBytes(block) ? null : block;
    }

    /**
     * The processor's blocks that sit where a raw image's base took them and not where the processor has them: what
     * an import made before {@link #rebaseRawImage} left. Empty for every other program.
     */
    static List<DisplacedBlock> displacedBy(Program p, boolean raw) throws Exception {
        Language language = p.getLanguage();
        long base = p.getImageBase().getOffset();
        if (!raw || base == 0 || language.getDefaultMemoryBlocks().length == 0) {
            return List.of();
        }
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        List<DisplacedBlock> displaced = new ArrayList<>();
        for (Map.Entry<String, Address> defined : definedStarts(p).entrySet()) {
            MemoryBlock block = p.getMemory().getBlock(defined.getKey());
            if (block == null || GhidraLibraryEngine.holdsFileBytes(block) || !block.getStart().getAddressSpace().equals(space)) {
                continue;
            }
            Address its = space.getAddress(defined.getValue().getOffset());
            if (!block.getStart().equals(its) && block.getStart().equals(its.addWrap(base))) {
                displaced.add(new DisplacedBlock(block.getName(), block.getStart().toString(), its.toString()));
            }
        }
        return displaced;
    }

    /**
     * The processor's entry points that a raw image's base took along, under every language that names any: an entry
     * point one base away from where the definition has it, and none there. The labels stayed, pinned outside the
     * processor's blocks, so only the entry points tell such an import from one made since. Empty for every other
     * program.
     */
    static List<DisplacedEntryPoint> displacedEntryPoints(Program p, boolean raw) {
        long base = p.getImageBase().getOffset();
        if (!raw || base == 0) {
            return List.of();
        }
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        SymbolTable symbols = p.getSymbolTable();
        List<DisplacedEntryPoint> displaced = new ArrayList<>();
        for (AddressLabelInfo info : p.getLanguage().getDefaultSymbols()) {
            Address its = info.getAddress();
            if (!info.isEntry() || !its.getAddressSpace().equals(space)) {
                continue;
            }
            Address moved = its.addWrap(base);
            if (symbols.isExternalEntryPoint(moved) && !symbols.isExternalEntryPoint(its)) {
                displaced.add(new DisplacedEntryPoint(info.getLabel(), moved.toString(), its.toString()));
            }
        }
        return displaced;
    }

    // A definition says where its block goes only by making it, so each is made in a program nothing keeps.
    private static Map<String, Address> definedStarts(Program p) throws Exception {
        Object consumer = new Object();
        // The program's own compiler spec is a wrapper made for that program, and a new program takes the language's.
        ProgramDB scratch = new ProgramDB(
                "processor defaults",
                p.getLanguage(),
                p.getLanguage().getCompilerSpecByID(p.getCompilerSpec().getCompilerSpecID()),
                consumer);
        try {
            Map<String, Address> starts = new LinkedHashMap<>();
            AddressSpace space = scratch.getAddressFactory().getDefaultAddressSpace();
            int tx = scratch.startTransaction("Processor defaults");
            try {
                for (MemoryBlockDefinition definition : scratch.getLanguage().getDefaultMemoryBlocks()) {
                    try {
                        MemoryBlock block = definition.createBlock(scratch);
                        if (block.getStart().getAddressSpace().equals(space)) {
                            starts.put(block.getName(), block.getStart());
                        }
                    } catch (MemoryConflictException | AddressOverflowException | InvalidAddressException e) {
                        // A block its own definition cannot make is in no program, so none can be displaced.
                    }
                }
            } finally {
                scratch.endTransaction(tx, true);
            }
            return starts;
        } finally {
            scratch.release(consumer);
        }
    }
}
