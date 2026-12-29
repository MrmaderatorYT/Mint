package com.ccs.mint.plugin;

import android.os.Binder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.After;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.io.File;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

/**
 * Descriptor access is a protocol rule, so it is asserted on the wire: exactly one binary
 * descriptor and one bounded plugin copy, and neither a surplus nor an unusable handle may pass.
 *
 * <p>A {@link Parcel} needs the Android runtime, so this half is instrumentation even though it
 * never binds the isolated service. The client-side counter is {@code SandboxCallTest}.
 */
@RunWith(AndroidJUnit4.class)
public final class SandboxProtocolParcelTest {
    private final List<File> files = new ArrayList<>();
    private final List<ParcelFileDescriptor> open = new ArrayList<>();

    private File file(String name, int bytes) throws Exception { return file(name, bytes, true); }

    private File file(String name, int bytes, boolean readOnly) throws Exception {
        File file = File.createTempFile(name, ".bin", InstrumentationRegistry.getInstrumentation()
                .getTargetContext().getCodeCacheDir());
        try (FileOutputStream output = new FileOutputStream(file)) {
            byte[] data = new byte[bytes];
            for (int index = 0; index < bytes; ++index) data[index] = (byte) index;
            output.write(data);
            output.getFD().sync();
        }
        if (readOnly) assertTrue(file.setReadOnly());
        files.add(file);
        return file;
    }

    private ParcelFileDescriptor descriptor(String name, int bytes) throws Exception {
        ParcelFileDescriptor descriptor = ParcelFileDescriptor.open(file(name, bytes), ParcelFileDescriptor.MODE_READ_ONLY);
        open.add(descriptor);
        return descriptor;
    }

    @After public void clean() {
        for (ParcelFileDescriptor descriptor : open) try { descriptor.close(); } catch (Exception ignored) { }
        for (File file : files) file.delete();
    }

    /** Writes the handshake bytes and then whatever descriptor list the case wants. */
    private static Parcel request(int declared) {
        Parcel data = Parcel.obtain();
        data.writeInterfaceToken(SandboxProtocol.SERVICE);
        data.writeStrongBinder(new Binder());
        data.writeInt(SandboxProtocol.VERSION);
        data.writeInt(declared);
        return data;
    }

    /** The tail after the descriptors, as the client writes it. */
    private static void tail(Parcel data) {
        data.writeString("sandbox_probe/probe");
        data.writeString("");
        data.writeString("");
        data.writeLong(0);
        data.writeLong(0);
        data.writeInt(0);
    }

    /**
     * Mirrors the service: rewind a locally built parcel (a Binder transaction starts at 0), read
     * the interface token, then the callback, then the body.
     */
    private static SandboxProtocol.Request parse(Parcel data) {
        data.setDataPosition(0);
        data.enforceInterface(SandboxProtocol.SERVICE);
        return SandboxProtocol.readRun(data, data.readStrongBinder());
    }

    private static Parcel full(Parcel data, ParcelFileDescriptor... descriptors) {
        for (ParcelFileDescriptor descriptor : descriptors) descriptor.writeToParcel(data, 0);
        tail(data);
        return data;
    }

    @Test public void twoDescriptorsParseAndBecomeOneRequest() throws Exception {
        ParcelFileDescriptor binary = descriptor("binary", 64), plugin = descriptor("plugin", 8);
        Parcel data = full(request(2), binary, plugin);
        try {
            SandboxProtocol.Request parsed = parse(data);
            assertEquals(2, SandboxCall.DESCRIPTORS);
            assertTrue("the binary handle survives the exchange", parsed.binary.getFileDescriptor().valid());
            assertTrue(parsed.plugin.getFileDescriptor().valid());
            assertEquals(binary.getStatSize(), parsed.binary.getStatSize());
            assertEquals("sandbox_probe/probe", parsed.command);
            assertFalse(parsed.slice);
            assertEquals(0, data.dataAvail());
            // The worker re-checks both handles before reading a byte.
            SandboxProtocol.checkDescriptor(parsed.binary, SandboxProtocol.MAX_BINARY_BYTES);
            SandboxProtocol.checkDescriptor(parsed.plugin, SandboxProtocol.MAX_PLUGIN_BYTES);
            parsed.close();
        } finally { data.recycle(); }
    }

    @Test public void aThirdDescriptorIsRefusedByTheDeclaredCount() throws Exception {
        ParcelFileDescriptor binary = descriptor("binary", 64), plugin = descriptor("plugin", 8), extra = descriptor("extra", 8);
        Parcel data = full(request(3), binary, plugin, extra);
        try {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> parse(data));
            assertTrue(error.getMessage(), error.getMessage().contains("exactly two descriptors"));
        } finally { data.recycle(); }
    }

    @Test public void aShortBodyCannotBecomeARequest() throws Exception {
        ParcelFileDescriptor binary = descriptor("binary", 64);
        Parcel declaredOne = full(request(1), binary);
        try {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> parse(declaredOne));
            assertTrue(error.getMessage(), error.getMessage().contains("exactly two descriptors"));
        } finally { declaredOne.recycle(); }

        // A sender that claims two but cannot deliver the second handle fails the same way.
        ParcelFileDescriptor plugin = descriptor("plugin", 8);
        Parcel truncated = request(2);
        try {
            binary.writeToParcel(truncated, 0);
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> parse(truncated));
            assertTrue(error.getMessage(), error.getMessage().contains("exactly two descriptors"));
        } finally { truncated.recycle(); }
        assertTrue(plugin.getFileDescriptor().valid());
    }

    @Test public void aSurplusFieldAfterTheCopyIsRefused() throws Exception {
        ParcelFileDescriptor binary = descriptor("binary", 64), plugin = descriptor("plugin", 8);
        Parcel data = full(request(2), binary, plugin);
        data.writeInt(7);
        try {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> parse(data));
            assertTrue(error.getMessage(), error.getMessage().contains("Invalid isolated command request"));
        } finally { data.recycle(); }
    }

    @Test public void theWorkerRejectsUnusableOrWritableHandles() throws Exception {
        File regular = file("regular", 32, false);
        try (ParcelFileDescriptor writable = ParcelFileDescriptor.open(regular, ParcelFileDescriptor.MODE_READ_WRITE)) {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> SandboxProtocol.checkDescriptor(writable, SandboxProtocol.MAX_BINARY_BYTES));
            assertTrue(error.getMessage(), error.getMessage().contains("read-only"));
        }
        try (ParcelFileDescriptor directory = ParcelFileDescriptor.open(
                InstrumentationRegistry.getInstrumentation().getTargetContext().getCodeCacheDir(),
                ParcelFileDescriptor.MODE_READ_ONLY)) {
            assertThrows(IllegalArgumentException.class, () -> SandboxProtocol.checkDescriptor(directory, SandboxProtocol.MAX_BINARY_BYTES));
        }
        ParcelFileDescriptor closed = ParcelFileDescriptor.open(regular, ParcelFileDescriptor.MODE_READ_ONLY);
        closed.close();
        assertThrows(Exception.class, () -> SandboxProtocol.checkDescriptor(closed, SandboxProtocol.MAX_BINARY_BYTES));
        assertThrows(IllegalArgumentException.class, () -> SandboxProtocol.checkDescriptor(null, SandboxProtocol.MAX_BINARY_BYTES));

        // The bound itself: the plugin copy maximum is the smaller of the two, and it is honoured.
        SandboxProtocol.checkDescriptor(descriptor("small", 16), SandboxProtocol.MAX_PLUGIN_BYTES);
        assertEquals(16L * 1024 * 1024, SandboxProtocol.MAX_PLUGIN_BYTES);
        assertThrows(IllegalArgumentException.class, () -> SandboxProtocol.checkDescriptor(descriptor("tiny", 16), 8));
    }

    @Test public void aDifferentProtocolVersionIsNotParsed() throws Exception {
        Parcel data = Parcel.obtain();
        data.writeInterfaceToken(SandboxProtocol.SERVICE);
        data.writeStrongBinder(new Binder());
        data.writeInt(SandboxProtocol.VERSION - 1);
        data.writeInt(2);
        try {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> parse(data));
            assertTrue(error.getMessage(), error.getMessage().contains("worker protocol"));
        } finally { data.recycle(); }
    }

    /** Android 10 reads the mode of a descriptor from the kernel's list, which has to say the same as fcntl. */
    @Test public void theKernelListsTheModeOfADescriptor() throws Exception {
        java.io.File file = java.io.File.createTempFile("mode", null,
                androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try (android.os.ParcelFileDescriptor read = android.os.ParcelFileDescriptor.open(file, android.os.ParcelFileDescriptor.MODE_READ_ONLY);
             android.os.ParcelFileDescriptor write = android.os.ParcelFileDescriptor.open(file, android.os.ParcelFileDescriptor.MODE_READ_WRITE)) {
            org.junit.Assert.assertEquals(android.system.OsConstants.O_RDONLY, SandboxProtocol.reportedFlags(read.getFd()) & android.system.OsConstants.O_ACCMODE);
            org.junit.Assert.assertEquals(android.system.OsConstants.O_RDWR, SandboxProtocol.reportedFlags(write.getFd()) & android.system.OsConstants.O_ACCMODE);
        } finally {
            org.junit.Assert.assertTrue(file.delete());
        }
    }
}
