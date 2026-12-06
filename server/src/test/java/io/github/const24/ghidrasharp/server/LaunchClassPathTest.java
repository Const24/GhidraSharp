package io.github.const24.ghidrasharp.server;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.jar.Attributes;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** What {@code java.class.path} says after a start that names one jar: Ghidra finds its classes by that property. */
class LaunchClassPathTest {

    // A folder name with a space, a Latin-1 letter and two CJK ones, percent-encoded as the client writes it.
    private static final String FOLDER = "t\u00f6\u00f6l \u5de5\u5177";
    private static final String FOLDER_ENCODED = "t%C3%B6%C3%B6l%20%E5%B7%A5%E5%85%B7";

    @Test
    void one_jar_with_a_class_path_gives_its_entries_as_paths(@TempDir Path dir) throws IOException {
        Path lib = Files.createDirectories(dir.resolve(FOLDER).resolve("lib"));
        String root = dir.toUri().toString();
        Path jar = jarWith(dir.resolve("launch.jar"),
                root + FOLDER_ENCODED + "/lib/a.jar " + root + FOLDER_ENCODED + "/classes/ ../" + dir.getFileName() + "/b.jar");

        String expanded = LaunchClassPath.expanded(jar.getFileName().toString(), dir);

        assertEquals(String.join(File.pathSeparator,
                lib.resolve("a.jar").toString(), dir.resolve(FOLDER).resolve("classes").toString(), dir.resolve("b.jar").toString()),
                expanded);
    }

    @Test
    void a_classpath_that_names_its_jars_itself_is_left_as_it_is(@TempDir Path dir) throws IOException {
        Path jar = jarWith(dir.resolve("launch.jar"), dir.toUri() + "a.jar");
        String two = jar + File.pathSeparator + dir.resolve("other.jar");

        assertEquals(two, LaunchClassPath.expanded(two, dir));
    }

    @Test
    void one_jar_with_no_class_path_and_a_name_that_is_no_jar_are_left_as_they_are(@TempDir Path dir) throws IOException {
        Path plain = jarWith(dir.resolve("plain.jar"), null);
        Files.writeString(dir.resolve("notes.txt"), "not a jar");

        assertEquals("plain.jar", LaunchClassPath.expanded(plain.getFileName().toString(), dir));
        assertEquals("notes.txt", LaunchClassPath.expanded("notes.txt", dir));
        assertEquals("absent.jar", LaunchClassPath.expanded("absent.jar", dir));
        assertEquals("classes", LaunchClassPath.expanded("classes", dir));
    }

    // The client that wrote the jar waits for the line, and refuses a server that listens without one as older.
    @Test
    void the_property_is_set_and_a_line_says_so_only_when_the_classpath_came_from_one_jar(@TempDir Path dir) throws IOException {
        Path jar = jarWith(dir.resolve("launch.jar"), dir.toUri() + "a.jar " + dir.toUri() + "b.jar");
        String before = System.getProperty("java.class.path");
        try {
            System.setProperty("java.class.path", jar.toString());
            assertEquals("[GhidraSharpServer] classpath from " + jar + ": 2 entries", LaunchClassPath.expandProperty());
            assertEquals(dir.resolve("a.jar") + File.pathSeparator + dir.resolve("b.jar"), System.getProperty("java.class.path"));

            // Now a classpath that names its jars itself: no line, and nothing changed.
            assertNull(LaunchClassPath.expandProperty());
            assertEquals(dir.resolve("a.jar") + File.pathSeparator + dir.resolve("b.jar"), System.getProperty("java.class.path"));
        } finally {
            System.setProperty("java.class.path", before);
        }
    }

    private static Path jarWith(Path jar, String classPath) throws IOException {
        Manifest manifest = new Manifest();
        manifest.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        if (classPath != null) {
            manifest.getMainAttributes().put(Attributes.Name.CLASS_PATH, classPath);
        }
        try (OutputStream out = Files.newOutputStream(jar); JarOutputStream written = new JarOutputStream(out, manifest)) {
            written.flush();
        }
        return jar;
    }
}
