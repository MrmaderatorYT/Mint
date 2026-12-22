package com.ccs.mint.provider;

import android.database.Cursor;
import android.database.MatrixCursor;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.ProxyFileDescriptorCallback;
import android.os.storage.StorageManager;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.system.ErrnoException;
import android.system.OsConstants;
import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;

/** A real {@link DocumentsProvider} in its own process whose documents can be
 * made to deny access, fill up, drop bytes, end early or kill the provider
 * mid-transfer. Clean documents are served as plain file descriptors, the
 * way local storage providers do; faults that must act per byte use an
 * appfuse proxy descriptor or a pipe, the way virtual and cloud providers do. */
public final class FaultDocumentsProvider extends DocumentsProvider {
    public static final String AUTHORITY = "com.ccs.mint.test.faultdocuments";
    static final String ROOT = "fault-root";
    private static final String TAG = "MintFaultProvider";
    private static final String[] ROOT_COLUMNS = {
            Root.COLUMN_ROOT_ID, Root.COLUMN_FLAGS, Root.COLUMN_TITLE, Root.COLUMN_DOCUMENT_ID};
    private static final String[] DOCUMENT_COLUMNS = {
            Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE,
            Document.COLUMN_SIZE, Document.COLUMN_FLAGS, Document.COLUMN_LAST_MODIFIED};
    private HandlerThread io;

    @Override public boolean onCreate() { return true; }

    private synchronized Handler handler() {
        if (io == null) {
            io = new HandlerThread("fault-documents-io");
            io.start();
        }
        return new Handler(io.getLooper());
    }

    @Override public Cursor queryRoots(String[] projection) {
        MatrixCursor roots = new MatrixCursor(projection == null ? ROOT_COLUMNS : projection);
        roots.newRow().add(Root.COLUMN_ROOT_ID, ROOT).add(Root.COLUMN_FLAGS, Root.FLAG_SUPPORTS_CREATE)
                .add(Root.COLUMN_TITLE, "Mint fault storage").add(Root.COLUMN_DOCUMENT_ID, ROOT);
        return roots;
    }

    /** Every document lies in the root, so a grant for the root tree covers all of them. */
    @Override public boolean isChildDocument(String parent, String id) { return ROOT.equals(parent); }

    @Override public Cursor queryDocument(String id, String[] projection) throws FileNotFoundException {
        MatrixCursor documents = new MatrixCursor(projection == null ? DOCUMENT_COLUMNS : projection);
        if (ROOT.equals(id)) {
            documents.newRow().add(Document.COLUMN_DOCUMENT_ID, ROOT).add(Document.COLUMN_DISPLAY_NAME, "Mint fault storage")
                    .add(Document.COLUMN_MIME_TYPE, Document.MIME_TYPE_DIR).add(Document.COLUMN_FLAGS, Document.FLAG_DIR_SUPPORTS_CREATE);
            return documents;
        }
        addDocument(documents, id);
        return documents;
    }

    @Override public Cursor queryChildDocuments(String parent, String[] projection, String sortOrder)
            throws FileNotFoundException {
        MatrixCursor documents = new MatrixCursor(projection == null ? DOCUMENT_COLUMNS : projection);
        try {
            for (String id : FaultStore.documents(getContext())) addDocument(documents, id);
        } catch (IOException failure) {
            throw new FileNotFoundException(failure.getMessage());
        }
        return documents;
    }

    private void addDocument(MatrixCursor documents, String id) throws FileNotFoundException {
        try {
            File file = FaultStore.document(getContext(), id);
            if (!file.isFile()) throw new FileNotFoundException(id);
            documents.newRow().add(Document.COLUMN_DOCUMENT_ID, id)
                    .add(Document.COLUMN_DISPLAY_NAME, FaultStore.displayName(getContext(), id))
                    .add(Document.COLUMN_MIME_TYPE, "application/octet-stream").add(Document.COLUMN_SIZE, file.length())
                    .add(Document.COLUMN_FLAGS, Document.FLAG_SUPPORTS_WRITE | Document.FLAG_SUPPORTS_DELETE)
                    .add(Document.COLUMN_LAST_MODIFIED, file.lastModified());
        } catch (IOException failure) {
            throw new FileNotFoundException(failure.getMessage());
        }
    }

    @Override public String createDocument(String parent, String mimeType, String displayName)
            throws FileNotFoundException {
        try {
            return FaultStore.create(getContext(), displayName, null);
        } catch (IOException failure) {
            throw new FileNotFoundException(failure.getMessage());
        }
    }

    @Override public void deleteDocument(String id) throws FileNotFoundException {
        try {
            File file = FaultStore.document(getContext(), id);
            if (!file.isFile()) throw new FileNotFoundException(id);
            FaultStore.delete(getContext(), id);
        } catch (IOException failure) {
            throw new FileNotFoundException(failure.getMessage());
        }
    }

    @Override public ParcelFileDescriptor openDocument(String id, String mode, CancellationSignal signal)
            throws FileNotFoundException {
        try {
            File file = FaultStore.document(getContext(), id);
            if (!file.isFile()) throw new FileNotFoundException(id);
            boolean write = mode.indexOf('w') >= 0 || mode.indexOf('a') >= 0;
            FaultStore.Fault fault = FaultStore.armed(getContext(), id);
            if (fault != null && fault.applies(write)) {
                Log.i(TAG, "open " + id + " mode=" + mode + " fault=" + fault.kind + " after=" + fault.after);
                switch (fault.kind) {
                    case FaultStore.DENY: throw new SecurityException("Fault storage denies access to " + id);
                    case FaultStore.DENY_WRITE: throw new SecurityException("Fault storage denies writing " + id);
                    case FaultStore.FULL: return proxyWrite(id, file, fault.after, OsConstants.ENOSPC, false);
                    case FaultStore.FAIL_WRITE: return proxyWrite(id, file, fault.after, OsConstants.EIO, false);
                    case FaultStore.DIE_WRITE: return proxyWrite(id, file, fault.after, OsConstants.EIO, true);
                    case FaultStore.DROP_WRITE: return droppingPipe(file, fault.after);
                    case FaultStore.FAIL_READ: return proxyRead(id, file, fault.after, false);
                    case FaultStore.DIE_READ: return proxyRead(id, file, fault.after, true);
                    case FaultStore.EOF_READ: return endingPipe(file, fault.after);
                    default: break;
                }
            }
            return ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode));
        } catch (IOException failure) {
            throw new FileNotFoundException(failure.getMessage());
        }
    }

    /** The provider process ends the way a crashed or low-memory-killed one does. */
    private void die(String id, String why) {
        try { FaultStore.disarm(getContext(), id); } catch (IOException ignored) { }
        Log.w(TAG, "killing provider process " + Process.myPid() + ": " + why);
        Process.killProcess(Process.myPid());
    }

    private ParcelFileDescriptor proxyWrite(String id, File file, long after, int errno, boolean dieAtLimit)
            throws IOException {
        final RandomAccessFile target = new RandomAccessFile(file, "rw");
        target.setLength(0);
        StorageManager storage = getContext().getSystemService(StorageManager.class);
        return storage.openProxyFileDescriptor(ParcelFileDescriptor.MODE_WRITE_ONLY, new ProxyFileDescriptorCallback() {
            @Override public long onGetSize() throws ErrnoException {
                try { return target.length(); } catch (IOException failure) { throw new ErrnoException("onGetSize", OsConstants.EIO); }
            }

            @Override public int onWrite(long offset, int size, byte[] data) throws ErrnoException {
                try {
                    if (offset + size <= after) {
                        target.seek(offset);
                        target.write(data, 0, size);
                        return size;
                    }
                    int fits = (int) Math.max(0, after - offset);
                    target.seek(offset);
                    target.write(data, 0, fits);
                    target.getFD().sync();
                    if (dieAtLimit) die(id, "write reached " + after + " bytes");
                    throw new ErrnoException("onWrite", errno);
                } catch (IOException failure) {
                    throw new ErrnoException("onWrite", OsConstants.EIO);
                }
            }

            @Override public void onFsync() throws ErrnoException {
                try { target.getFD().sync(); } catch (IOException failure) { throw new ErrnoException("onFsync", OsConstants.EIO); }
            }

            @Override public void onRelease() {
                try { target.close(); } catch (IOException ignored) { }
            }
        }, handler());
    }

    private ParcelFileDescriptor proxyRead(String id, File file, long after, boolean dieAtLimit) throws IOException {
        final RandomAccessFile source = new RandomAccessFile(file, "r");
        StorageManager storage = getContext().getSystemService(StorageManager.class);
        return storage.openProxyFileDescriptor(ParcelFileDescriptor.MODE_READ_ONLY, new ProxyFileDescriptorCallback() {
            @Override public long onGetSize() throws ErrnoException {
                try { return source.length(); } catch (IOException failure) { throw new ErrnoException("onGetSize", OsConstants.EIO); }
            }

            @Override public int onRead(long offset, int size, byte[] data) throws ErrnoException {
                if (offset + size > after) {
                    if (dieAtLimit) die(id, "read reached " + after + " bytes");
                    throw new ErrnoException("onRead", OsConstants.EIO);
                }
                try {
                    source.seek(offset);
                    int count = source.read(data, 0, size);
                    return Math.max(count, 0);
                } catch (IOException failure) {
                    throw new ErrnoException("onRead", OsConstants.EIO);
                }
            }

            @Override public void onRelease() {
                try { source.close(); } catch (IOException ignored) { }
            }
        }, handler());
    }

    /** Accepts everything and stores only a prefix, like a provider whose
     * upload died after the app's stream had already closed cleanly. */
    private ParcelFileDescriptor droppingPipe(File file, long after) throws IOException {
        ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        new Thread(() -> {
            try (InputStream input = new ParcelFileDescriptor.AutoCloseInputStream(pipe[0]);
                 FileOutputStream output = new FileOutputStream(file)) {
                byte[] buffer = new byte[65536];
                long kept = 0;
                int count;
                while ((count = input.read(buffer)) != -1) {
                    int keep = (int) Math.max(0, Math.min(count, after - kept));
                    output.write(buffer, 0, keep);
                    kept += keep;
                }
                output.getFD().sync();
            } catch (IOException failure) {
                Log.w(TAG, "dropping pipe", failure);
            }
        }, "fault-documents-drop").start();
        return pipe[1];
    }

    /** Serves a prefix and then a clean end of file, which is all a reader of a
     * pipe sees when the provider stops writing. */
    private ParcelFileDescriptor endingPipe(File file, long after) throws IOException {
        ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        new Thread(() -> {
            try (InputStream input = new FileInputStream(file);
                 OutputStream output = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1])) {
                byte[] buffer = new byte[65536];
                long served = 0;
                int count;
                while (served < after && (count = input.read(buffer, 0, (int) Math.min(buffer.length, after - served))) != -1) {
                    output.write(buffer, 0, count);
                    served += count;
                }
            } catch (IOException failure) {
                Log.w(TAG, "ending pipe", failure);
            }
        }, "fault-documents-eof").start();
        return pipe[0];
    }
}
