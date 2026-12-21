package com.ccs.mint.provider;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Documents and armed faults of the fault provider, kept in the test
 * package's private files so they survive the provider process dying. */
final class FaultStore {
    /** Refuse every open of the document with SecurityException. */
    static final String DENY = "deny";
    /** Refuse write opens with SecurityException; reads still work. */
    static final String DENY_WRITE = "deny-write";
    /** Writes through a proxy descriptor fail with ENOSPC beyond {@code after} bytes. */
    static final String FULL = "full";
    /** The provider process kills itself once a write reaches {@code after} bytes. One shot. */
    static final String DIE_WRITE = "die-write";
    /** Writes through a proxy descriptor fail with EIO beyond {@code after} bytes; the provider lives. */
    static final String FAIL_WRITE = "fail-write";
    /** Reads through a proxy descriptor fail with EIO beyond {@code after} bytes; the provider lives. */
    static final String FAIL_READ = "fail-read";
    /** Writes go through a pipe; only the first {@code after} bytes are kept, silently. */
    static final String DROP_WRITE = "drop-write";
    /** The provider process kills itself once a read reaches {@code after} bytes. One shot. */
    static final String DIE_READ = "die-read";
    /** Reads go through a pipe that ends cleanly after {@code after} bytes. */
    static final String EOF_READ = "eof-read";

    static final class Fault {
        final String kind;
        final long after;

        Fault(String kind, long after) { this.kind = kind; this.after = after; }

        boolean applies(boolean write) {
            switch (kind) {
                case DENY: return true;
                case DENY_WRITE: case FULL: case FAIL_WRITE: case DIE_WRITE: case DROP_WRITE: return write;
                case DIE_READ: case FAIL_READ: case EOF_READ: return !write;
                default: return false;
            }
        }
    }

    private static File root(Context context) throws IOException {
        File root = new File(context.getFilesDir(), "fault-documents");
        if (!root.isDirectory() && !root.mkdirs()) throw new IOException("Cannot create fault document storage");
        return root;
    }

    static boolean validId(String id) { return id != null && id.matches("doc-[0-9a-f-]{36}"); }

    static File document(Context context, String id) throws IOException {
        if (!validId(id)) throw new IOException("Not a fault document: " + id);
        return new File(root(context), id + ".bin");
    }

    private static File name(Context context, String id) throws IOException { return new File(root(context), id + ".name"); }
    private static File faultFile(Context context, String id) throws IOException { return new File(root(context), id + ".fault"); }

    static String create(Context context, String displayName, byte[] contents) throws IOException {
        String id = "doc-" + UUID.randomUUID();
        write(name(context, id), displayName.getBytes(StandardCharsets.UTF_8));
        write(document(context, id), contents == null ? new byte[0] : contents);
        return id;
    }

    static String displayName(Context context, String id) throws IOException {
        File name = name(context, id);
        return name.isFile() ? new String(Files.readAllBytes(name.toPath()), StandardCharsets.UTF_8) : id;
    }

    static List<String> documents(Context context) throws IOException {
        List<String> ids = new ArrayList<>();
        File[] files = root(context).listFiles();
        if (files == null) return ids;
        for (File file : files) {
            String name = file.getName();
            if (name.endsWith(".bin") && validId(name.substring(0, name.length() - 4)))
                ids.add(name.substring(0, name.length() - 4));
        }
        return ids;
    }

    static void delete(Context context, String id) throws IOException {
        Files.deleteIfExists(document(context, id).toPath());
        Files.deleteIfExists(name(context, id).toPath());
        Files.deleteIfExists(faultFile(context, id).toPath());
    }

    static void arm(Context context, String id, String kind, long after) throws IOException {
        if (!validId(id)) throw new IOException("Not a fault document: " + id);
        write(faultFile(context, id), (kind + " " + after).getBytes(StandardCharsets.US_ASCII));
    }

    static void disarm(Context context, String id) throws IOException {
        Files.deleteIfExists(faultFile(context, id).toPath());
    }

    static Fault armed(Context context, String id) throws IOException {
        File file = faultFile(context, id);
        if (!file.isFile()) return null;
        String[] parts = new String(Files.readAllBytes(file.toPath()), StandardCharsets.US_ASCII).trim().split(" ");
        return new Fault(parts[0], Long.parseLong(parts[1]));
    }

    private static void write(File file, byte[] bytes) throws IOException {
        try (FileOutputStream output = new FileOutputStream(file)) {
            output.write(bytes);
            output.getFD().sync();
        }
    }

    private FaultStore() {}
}
