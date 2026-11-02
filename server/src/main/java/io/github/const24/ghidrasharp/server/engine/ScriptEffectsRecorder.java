package io.github.const24.ghidrasharp.server.engine;

import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.framework.model.EventType;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.CommentChangeRecord;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.ScriptEffectRow;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.ScriptEffects;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * What Ghidra's change events said while a script ran. They carry no actor, and a rolled-back edit is delivered like any
 * other, so this is a report of effects and never a record of intent (D85).
 */
final class ScriptEffectsRecorder implements DomainObjectListener {

    private static final int MAX_ROWS = 10_000;

    private final Map<String, Integer> counts = new TreeMap<>();
    private final List<ScriptEffectRow> rows = new ArrayList<>();
    private final Set<Address> changedFunctions = new TreeSet<>();
    private boolean restored;
    private int rowsDropped;

    // On the event timer's thread or on the caller of flushEvents, whichever comes first.
    @Override
    public synchronized void domainObjectChanged(DomainObjectChangedEvent event) {
        for (int i = 0; i < event.numRecords(); i++) {
            take(event.getChangeRecord(i));
        }
    }

    private void take(DomainObjectChangeRecord record) {
        EventType type = record.getEventType();
        counts.merge(String.valueOf(type), 1, Integer::sum);
        // Also what a rollback, an undo, a script with events off and a new block all come to, so it says only that
        // something may have happened that no row shows.
        if (type == DomainObjectEvent.RESTORED) {
            restored = true;
            return;
        }
        if (!(record instanceof ProgramChangeRecord change)) {
            return;
        }
        Address at = change.getStart();
        if (type == ProgramEvent.SYMBOL_RENAMED) {
            add(new ScriptEffectRow("rename", text(at), text(record.getOldValue()), text(record.getNewValue()), ""));
        } else if (record instanceof CommentChangeRecord comment) {
            add(new ScriptEffectRow(
                    "comment", text(at), text(record.getOldValue()), text(record.getNewValue()), String.valueOf(comment.getCommentType())));
        } else if (type == ProgramEvent.SYMBOL_ADDED) {
            add(new ScriptEffectRow("label_added", text(at), "", text(record.getNewValue()), ""));
        } else if (type == ProgramEvent.SYMBOL_REMOVED) {
            // Its new value holds a symbol id, which is no name.
            add(new ScriptEffectRow("label_removed", text(at), text(record.getOldValue()), "", ""));
        } else if (type == ProgramEvent.FUNCTION_ADDED) {
            add(new ScriptEffectRow("function_added", text(at), "", "", ""));
        } else if (type == ProgramEvent.FUNCTION_REMOVED) {
            add(new ScriptEffectRow("function_removed", text(at), "", "", ""));
        } else if (type == ProgramEvent.FUNCTION_CHANGED && at != null) {
            changedFunctions.add(at);
        }
    }

    private void add(ScriptEffectRow row) {
        if (rows.size() < MAX_ROWS) {
            rows.add(row);
        } else {
            rowsDropped++;
        }
    }

    private static String text(Object value) {
        if (value == null) {
            return "";
        }
        return value instanceof Symbol symbol ? symbol.getName() : value.toString();
    }

    /** Delivers what is still queued, then reads back what the records could not say: one signature takes seven of them, none with a value. */
    ScriptEffects finish(Program program) {
        program.flushEvents();
        synchronized (this) {
            for (Address entry : changedFunctions) {
                Function function = program.getFunctionManager().getFunctionAt(entry);
                if (function != null) {
                    add(new ScriptEffectRow("function_signature", text(entry), "", function.getPrototypeString(false, false), ""));
                }
            }
            return new ScriptEffects(Map.copyOf(counts), List.copyOf(rows), !restored, rowsDropped);
        }
    }
}
