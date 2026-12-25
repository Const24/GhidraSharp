package io.github.const24.ghidrasharp.server.service;

import java.util.UUID;
import java.util.function.BooleanSupplier;

/**
 * Whose turn it is to call the engine. While a pass is open its own calls go in, and every other one waits until it
 * ends (B78). It knows nothing of Ghidra or of the wire.
 */
final class PassTurn {

    /** The open pass, or null: from its begin's return to the moment its end is asked for. */
    private String open;

    /** A pass is open, begins or ends: a call of no pass waits, and so does a second begin. */
    private boolean taken;

    /** The calls inside: the pass's own while one is open, and else anyone's. */
    private int inside;

    /**
     * Waits for a call's turn. {@code pass} is the pass it belongs to, or empty.
     *
     * @return false where that pass has ended, and the call must not run; after true, one {@link #leave()} is owed
     */
    synchronized boolean enter(String pass) {
        if (pass.isEmpty()) {
            waitWhile(() -> taken);
        } else if (!pass.equals(open)) {
            return false;
        }
        inside++;
        return true;
    }

    /** Whether {@code pass} is the open pass, and its end not asked for. */
    synchronized boolean isOpen(String pass) {
        return pass.equals(open);
    }

    /** The call that entered is through. */
    synchronized void leave() {
        inside--;
        notifyAll();
    }

    /** Waits until no pass is open and every call inside is through, ahead of the calls that come after it. */
    synchronized String begin() {
        waitWhile(() -> taken);
        taken = true;
        waitWhile(() -> inside > 0);
        open = UUID.randomUUID().toString();
        return open;
    }

    /**
     * Ends the pass: its calls on their way finish, any that comes later is refused, {@code how} runs with nobody inside,
     * and then the others have their turn.
     *
     * @return false where the pass has ended already, and {@code how} did not run
     */
    boolean end(String pass, Runnable how) {
        synchronized (this) {
            if (!pass.equals(open)) {
                return false;
            }
            open = null;
            waitWhile(() -> inside > 0);
        }
        try {
            how.run();
        } finally {
            synchronized (this) {
                taken = false;
                notifyAll();
            }
        }
        return true;
    }

    // An interrupt ends no wait: a call let in out of its turn would write into another's pass. The thread hears of it after.
    private void waitWhile(BooleanSupplier blocked) {
        boolean interrupted = false;
        while (blocked.getAsBoolean()) {
            try {
                wait();
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
