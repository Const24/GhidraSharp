package io.github.const24.ghidrasharp.server.service;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Whose turn it is while a pass is open, begins and ends (B78). No Ghidra, and no wire. */
class PassTurnTest {

    // Long enough for a wait that does not hold to be seen through.
    private static final long SETTLE_MS = 200;

    private final PassTurn turn = new PassTurn();
    private final List<String> order = Collections.synchronizedList(new ArrayList<>());
    private final ExecutorService callers = Executors.newCachedThreadPool();

    @AfterEach
    void stop() {
        callers.shutdownNow();
    }

    private static void waits(Future<?> call) {
        assertThrows(TimeoutException.class, () -> call.get(SETTLE_MS, TimeUnit.MILLISECONDS));
    }

    private static void ends(Future<?> call) throws Exception {
        call.get(10, TimeUnit.SECONDS);
    }

    private Future<?> call(String name, String pass) {
        return callers.submit(() -> {
            if (turn.enter(pass)) {
                order.add(name);
                turn.leave();
            } else {
                order.add(name + " refused");
            }
        });
    }

    @Test
    void a_call_of_no_pass_waits_until_the_pass_has_ended_and_the_passs_own_goes_in() throws Exception {
        String pass = turn.begin();

        Future<?> other = call("other", "");
        waits(other);
        ends(call("own", pass));
        assertTrue(turn.end(pass, () -> order.add("end")));
        ends(other);

        assertEquals(List.of("own", "end", "other"), order);
    }

    @Test
    void a_begin_waits_for_the_calls_inside_and_goes_ahead_of_those_that_come_after_it() throws Exception {
        assertTrue(turn.enter(""));
        Future<String> begun = callers.submit(() -> {
            String pass = turn.begin();
            order.add("begin");
            return pass;
        });
        waits(begun);
        Future<?> after = call("after", "");
        waits(after);

        turn.leave();
        String pass = begun.get(10, TimeUnit.SECONDS);
        waits(after);
        turn.end(pass, () -> order.add("end"));
        ends(after);

        assertEquals(List.of("begin", "end", "after"), order);
    }

    @Test
    void a_second_begin_waits_for_the_first_pass() throws Exception {
        String first = turn.begin();
        Future<String> second = callers.submit(turn::begin);
        waits(second);

        turn.end(first, () -> { });

        assertFalse(first.equals(second.get(10, TimeUnit.SECONDS)));
    }

    // A write sent in a pass and overtaken by its end would land as a plain one, on a program that was rolled back.
    @Test
    void an_end_waits_for_the_passs_calls_on_their_way_and_a_later_one_is_refused() throws Exception {
        String pass = turn.begin();
        assertTrue(turn.enter(pass));
        CountDownLatch asked = new CountDownLatch(1);
        Future<?> end = callers.submit(() -> {
            asked.countDown();
            turn.end(pass, () -> order.add("end"));
        });
        assertTrue(asked.await(10, TimeUnit.SECONDS));
        waits(end);
        ends(call("late", pass));
        order.add("on its way");
        turn.leave();
        ends(end);

        assertEquals(List.of("late refused", "on its way", "end"), order);
        assertFalse(turn.end(pass, () -> order.add("ended twice")));
        assertEquals(3, order.size());
    }

    @Test
    void an_end_that_fails_lets_the_others_in_all_the_same() throws Exception {
        String pass = turn.begin();

        assertThrows(IllegalStateException.class, () -> turn.end(pass, () -> {
            throw new IllegalStateException("the engine failed");
        }));

        ends(call("other", ""));
        assertEquals(List.of("other"), order);
    }
}
