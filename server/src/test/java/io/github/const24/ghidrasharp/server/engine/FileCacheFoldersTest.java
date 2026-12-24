package io.github.const24.ghidrasharp.server.engine;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** The folders servers starting at once race to make, made by threads that start at once. */
class FileCacheFoldersTest {

    private static final int THREADS = 6;
    private static final int ROUNDS = 200;

    // Threads that meet at a barrier meet in the race in nearly every round, where whole JVMs meet in it by chance.
    @Test
    void threads_that_make_them_at_once_on_a_fresh_folder_all_pass(@TempDir Path dir) throws Exception {
        CyclicBarrier together = new CyclicBarrier(THREADS);
        List<String> failures = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(THREADS)) {
            for (int round = 0; round < ROUNDS; round++) {
                Path cache = Files.createDirectory(dir.resolve("round-" + round));
                List<Future<Void>> made = new ArrayList<>();
                for (int thread = 0; thread < THREADS; thread++) {
                    made.add(pool.submit(() -> {
                        together.await();
                        FileCacheFolders.make(cache);
                        return null;
                    }));
                }
                for (Future<Void> one : made) {
                    try {
                        one.get();
                    } catch (ExecutionException e) {
                        failures.add("round " + round + ": " + e.getCause());
                    }
                }
                assertTrue(Files.isDirectory(cache.resolve("fscache2").resolve("new")), "round " + round + " left no folder");
            }
        }
        assertTrue(failures.isEmpty(), () -> failures.size() + " of " + THREADS * ROUNDS + " makes threw, the first in " + failures.get(0));
    }
}
