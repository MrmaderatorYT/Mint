package com.ccs.mint.plugin;

import android.os.IBinder;
import android.os.Build;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;

/** Private Binder protocol. No object deserialization or host Session handles. */
final class SandboxProtocol {
    static final String SERVICE = "com.ccs.mint.plugin.worker.v1";
    static final String RESULT = "com.ccs.mint.plugin.result.v1";
    static final int HELLO = 1, RUN = 2, DELIVER = 1;
    /**
     * 2 adds the declared descriptor count to the RUN body. The count is a field, not an
     * implication of the remaining bytes, so a third descriptor is a named refusal instead of a
     * string that happens to parse out of the wrong offset.
     */
    static final int VERSION = 2;
    static final int MAX_REQUEST_BYTES = 16 * 1024;
    static final int MAX_RESPONSE_BYTES = 64 * 1024;
    static final int MAX_RESULT_CHARS = 24000;
    /** Original binary this process may map. */
    static final long MAX_BINARY_BYTES = 512L * 1024 * 1024;
    /** The read-only plugin copy the caller made; the same bound the UI enforces. */
    static final long MAX_PLUGIN_BYTES = 16L * 1024 * 1024;
    private SandboxProtocol() {}

    /** One validated RUN request. Owning the two descriptors is part of the value. */
    static final class Request {
        final IBinder callback;
        final ParcelFileDescriptor binary, plugin;
        final String command, arguments, architecture;
        final long base, entry;
        final boolean slice;

        Request(IBinder callback, ParcelFileDescriptor binary, ParcelFileDescriptor plugin, String command,
                String arguments, String architecture, long base, long entry, boolean slice) {
            this.callback = callback; this.binary = binary; this.plugin = plugin;
            this.command = command; this.arguments = arguments; this.architecture = architecture;
            this.base = base; this.entry = entry; this.slice = slice;
        }

        void close() {
            close(binary);
            close(plugin);
        }

        private static void close(ParcelFileDescriptor descriptor) {
            if (descriptor != null) try { descriptor.close(); } catch (Exception ignored) { }
        }
    }

    /**
     * Reads the RUN body behind the handshake bytes.
     *
     * <p>The descriptor set is a protocol rule, not a convenience: one binary descriptor and one
     * bounded plugin copy. The declared count must be exactly {@link SandboxCall#DESCRIPTORS} and
     * both entries must be readable, so a short body, a surplus descriptor or an appended field is
     * refused before a single byte of either file is read.
     */
    static Request readRun(Parcel data, IBinder callback) {
        if (callback == null || data.readInt() != VERSION) throw new IllegalArgumentException("Invalid worker protocol");
        if (data.readInt() != SandboxCall.DESCRIPTORS) throw new IllegalArgumentException("Worker request needs exactly two descriptors");
        ParcelFileDescriptor binary, plugin;
        try {
            binary = ParcelFileDescriptor.CREATOR.createFromParcel(data);
            plugin = ParcelFileDescriptor.CREATOR.createFromParcel(data);
        } catch (RuntimeException error) { throw new IllegalArgumentException("Worker request needs exactly two descriptors"); }
        if (binary == null || plugin == null) throw new IllegalArgumentException("Worker request needs exactly two descriptors");
        String command = data.readString(), arguments = data.readString(), architecture = data.readString();
        long base = data.readLong(), entry = data.readLong();
        boolean slice = data.readInt() != 0;
        if (data.dataAvail() != 0 || command == null || command.isEmpty() || command.length() > 160 || arguments == null || arguments.length() > 4096 ||
                command.indexOf('\0') >= 0 || arguments.indexOf('\0') >= 0 || architecture == null || architecture.length() > 64 || architecture.indexOf('\0') >= 0)
            throw new IllegalArgumentException("Invalid isolated command request");
        return new Request(callback, binary, plugin, command, arguments, architecture, base, entry, slice);
    }

    /**
     * Re-checks a received descriptor at the worker, after the sender's claims: a closed, read-write
     * or non-regular descriptor is refused instead of being read as bytes.
     */
    static void checkDescriptor(ParcelFileDescriptor descriptor, long maximum) throws Exception {
        if (descriptor == null) throw new IllegalArgumentException("Missing read-only descriptor");
        StructStat info = Os.fstat(descriptor.getFileDescriptor());
        int mode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                ? Os.fcntlInt(descriptor.getFileDescriptor(), OsConstants.F_GETFL, 0) : reportedFlags(descriptor.getFd());
        if (!OsConstants.S_ISREG(info.st_mode) || info.st_size <= 0 || info.st_size > maximum || (mode & OsConstants.O_ACCMODE) != OsConstants.O_RDONLY)
            throw new IllegalArgumentException("Worker accepts bounded, regular read-only files only");
    }

    /** The flags of a descriptor as the kernel lists them in octal. Android 10 has no public fcntl. */
    static int reportedFlags(int descriptor) throws java.io.IOException {
        for (String line : java.nio.file.Files.readAllLines(java.nio.file.Paths.get("/proc/self/fdinfo/" + descriptor)))
            if (line.startsWith("flags:")) return Integer.parseUnsignedInt(line.substring(6).trim(), 8);
        throw new java.io.IOException("The descriptor has no flags");
    }
}
