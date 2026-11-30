package io.github.const24.ghidrasharp.server;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.Attributes;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * The classpath a client's start carries in one jar's manifest, written back into {@code java.class.path}.
 *
 * <p>The client names a single jar that holds only a {@code Class-Path}, so that no path of the server or of Ghidra
 * is on java's command line, which Windows reads through the ANSI code page and cuts at 32,767 characters. The JVM
 * loads from every entry of that manifest, but the property still says the one jar, and Ghidra finds its analyzers,
 * loaders and the classpath it compiles a script against by reading the property (docs/bridge/decisions.md, B-D-1).
 */
final class LaunchClassPath {

    /** What starts the line that says the classpath came from a start's jar. The client reads it. */
    static final String TAKEN_LINE = "[GhidraSharpServer] classpath from ";

    /**
     * Sets {@code java.class.path} to what {@link #expanded} makes of it, before anything of Ghidra runs.
     *
     * @return the line that says so, for the client that wrote the jar; {@code null} when the classpath is not one
     *     jar with a {@code Class-Path} and stays as it is
     */
    static String expandProperty() {
        String classPath = System.getProperty("java.class.path");
        if (classPath == null) {
            return null;
        }
        String expanded = expanded(classPath, Path.of("").toAbsolutePath());
        if (expanded.equals(classPath)) {
            return null;
        }
        System.setProperty("java.class.path", expanded);
        return TAKEN_LINE + classPath + ": " + expanded.split(File.pathSeparator).length + " entries";
    }

    /**
     * The entries of the manifest's {@code Class-Path} where the classpath is one jar that has one, each as a path and
     * joined as a classpath is; else the classpath as it is. A launch that names its jars itself is left alone, and so
     * is a library's own {@code Class-Path}.
     */
    static String expanded(String classPath, Path workingDirectory) {
        if (classPath.isEmpty() || classPath.contains(File.pathSeparator)) {
            return classPath;
        }
        Path jar = workingDirectory.resolve(classPath);
        if (!Files.isRegularFile(jar)) {
            return classPath;
        }
        String listed;
        try (JarFile file = new JarFile(jar.toFile())) {
            Manifest manifest = file.getManifest();
            listed = manifest == null ? null : manifest.getMainAttributes().getValue(Attributes.Name.CLASS_PATH);
        } catch (IOException notAJar) {
            return classPath;
        }
        if (listed == null || listed.isBlank()) {
            return classPath;
        }
        List<String> entries = new ArrayList<>();
        URI base = jar.toUri();
        for (String entry : listed.trim().split("\\s+")) {
            try {
                // Relative to the jar, as the class loader reads an entry.
                URI url = base.resolve(new URI(entry));
                entries.add("file".equals(url.getScheme()) ? Path.of(url).toString() : entry);
            } catch (URISyntaxException | IllegalArgumentException unreadable) {
                entries.add(entry);
            }
        }
        return String.join(File.pathSeparator, entries);
    }

    private LaunchClassPath() {
    }
}
