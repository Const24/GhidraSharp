package io.github.const24.ghidrasharp.server.engine;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The two folders of Ghidra's file cache. Ghidra makes them on a JVM's first import by a check and then a make, which throws
 * where another JVM made one in between: of several servers started at once, one could fail its first project so (B72).
 */
final class FileCacheFolders {

    private FileCacheFolders() {
    }

    /** Makes both in {@code userCache}, Ghidra's user cache folder; one that another process makes meanwhile is taken as made. */
    static void make(Path userCache) throws IOException {
        Files.createDirectories(userCache.resolve("fscache2").resolve("new"));
    }
}
