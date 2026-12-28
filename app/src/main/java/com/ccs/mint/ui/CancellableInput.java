package com.ccs.mint.ui;

import android.content.Context;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.net.Uri;
import android.os.CancellationSignal;
import android.provider.OpenableColumns;

import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A provider can block inside open, read, query, close or even cancellation.
 * The project worker waits for at most one poll after Stop. Provider threads
 * own only the source and two reusable blocks, never a project or stage.
 */
final class CancellableInput extends InputStream {
    private static final int POLL_MS = 50;
    private static final ThreadPoolExecutor READERS = pool("Mint-document");
    private static final ThreadPoolExecutor STOPS = pool("Mint-document-stop");

    // No unbounded queue behind an unresponsive provider. A stuck request
    // cannot hold the single workspace thread or monopolize every reader.
    private static ThreadPoolExecutor pool(String name) {
        return new ThreadPoolExecutor(0, 8, 10, TimeUnit.SECONDS, new SynchronousQueue<>(), task -> {
            Thread thread = new Thread(task, name);
            thread.setDaemon(true);
            return thread;
        });
    }

    static ProjectStore.InputSource document(Context context, Uri uri) {
        // Keep resolver support for compressed android.resource streams.
        if (!"content".equals(uri.getScheme())) return () -> context.getContentResolver().openInputStream(uri);
        return new ProjectStore.InputSource() {
            private final CancellationSignal signal = new CancellationSignal();

            @Override public InputStream open() throws IOException {
                AssetFileDescriptor file = context.getContentResolver().openAssetFileDescriptor(uri, "r", signal);
                if (file == null) throw new IOException("Cannot open document");
                try {
                    return file.createInputStream(); // The stream now owns the descriptor, including its slice.
                } catch (IOException | RuntimeException failure) {
                    try { file.close(); } catch (IOException close) { failure.addSuppressed(close); }
                    throw failure;
                }
            }

            @Override public void cancel() { signal.cancel(); }
        };
    }

    static InputStream open(Context context, Uri uri, AtomicBoolean cancel) throws IOException {
        return new CancellableInput(document(context, uri), cancel);
    }

    static String displayName(Context context, Uri uri, AtomicBoolean cancel) throws IOException {
        if ("content".equals(uri.getScheme())) {
            CancellationSignal signal = new CancellationSignal();
            Future<String> query = submit(() -> {
                try (Cursor cursor = context.getContentResolver().query(uri,
                        new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null, signal)) {
                    if (cursor != null && cursor.moveToFirst()) {
                        int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                        if (column >= 0) return cursor.getString(column);
                    }
                } catch (RuntimeException ignored) {
                    // Metadata is optional for a readable document.
                }
                return null;
            }, cancel);
            try {
                String name = await(query, cancel);
                if (name != null && !name.trim().isEmpty()) return name;
            } finally {
                if (!query.isDone()) stop(query, signal::cancel);
            }
        }
        String name = uri.getLastPathSegment();
        return name == null || name.isEmpty() ? "input.bin" : name;
    }

    private static <T> Future<T> submit(Callable<T> task, AtomicBoolean cancel) throws IOException {
        check(cancel);
        try { return READERS.submit(task); }
        catch (RejectedExecutionException busy) { throw new IOException("Too many pending document requests", busy); }
    }

    private static void stop(Future<?> task, Runnable abort) {
        try {
            STOPS.execute(() -> {
                task.cancel(true);
                try { abort.run(); } catch (RuntimeException ignored) { /* Provider already gone. */ }
            });
        } catch (RejectedExecutionException busy) {
            // Even provider cancellation can stall. Keep the pool bounded.
            // The reader will release a late stream in finally.
            task.cancel(false);
        }
    }

    private static void check(AtomicBoolean cancel) throws IOException {
        if (cancel.get()) throw new IOException("Import cancelled");
    }

    private static <T> T await(Future<T> task, AtomicBoolean cancel) throws IOException {
        try {
            for (;;) {
                check(cancel);
                try { return task.get(POLL_MS, TimeUnit.MILLISECONDS); }
                catch (TimeoutException retry) { /* Check Stop again. */ }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Import interrupted", interrupted);
        } catch (ExecutionException failed) {
            Throwable cause = failed.getCause();
            if (cause instanceof IOException) throw (IOException) cause;
            if (cause instanceof RuntimeException) throw (RuntimeException) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw new IOException("Document read failed", cause);
        }
    }

    private static final class Block {
        final byte[] bytes;
        int length;
        Block(int size) { bytes = new byte[size]; }
    }
    private static final Block END = new Block(0);
    private final ArrayBlockingQueue<Block> free = new ArrayBlockingQueue<>(2);
    private final ArrayBlockingQueue<Block> ready = new ArrayBlockingQueue<>(3); // Two blocks and END.
    private final AtomicReference<InputStream> active = new AtomicReference<>();
    private final ProjectStore.InputSource source;
    private final AtomicBoolean cancel;
    private final Future<Void> reader;
    private volatile boolean closed;
    private Block current;
    private int offset;

    CancellableInput(ProjectStore.InputSource source, AtomicBoolean cancel) throws IOException {
        this.source = source;
        this.cancel = cancel;
        free.add(new Block(65536));
        free.add(new Block(65536));
        reader = submit(() -> {
            try {
                InputStream input = source.open();
                if (input == null) throw new IOException("Cannot read binary");
                active.set(input);
                while (!closed && !cancel.get()) {
                    Block next = free.take();
                    if (closed || cancel.get()) break;
                    next.length = input.read(next.bytes);
                    if (next.length < 0 || closed || cancel.get()) break;
                    if (next.length == 0) free.add(next);
                    else ready.add(next);
                }
                return null;
            } finally {
                try { release(); } finally { ready.add(END); }
            }
        }, cancel);
    }

    private void release() throws IOException {
        InputStream input = active.getAndSet(null);
        if (input != null) input.close();
    }

    private boolean availableBlock() throws IOException {
        if (closed) throw new IOException("Input is closed");
        check(cancel);
        if (current == END) return false;
        if (current != null && offset == current.length) {
            free.add(current);
            current = null;
        }
        try {
            while (current == null) {
                current = ready.poll(POLL_MS, TimeUnit.MILLISECONDS);
                offset = 0;
                check(cancel);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Import interrupted", interrupted);
        }
        if (current != END) return true;
        await(reader, cancel); // Surface open, read and close errors before EOF.
        return false;
    }

    @Override public int read() throws IOException {
        return availableBlock() ? current.bytes[offset++] & 255 : -1;
    }

    @Override public int read(byte[] target, int start, int count) throws IOException {
        if (start < 0 || count < 0 || count > target.length - start) throw new IndexOutOfBoundsException();
        if (count == 0) return 0;
        if (!availableBlock()) return -1;
        int copied = Math.min(count, current.length - offset);
        System.arraycopy(current.bytes, offset, target, start, copied);
        offset += copied;
        return copied;
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        if (reader.isDone()) return;
        free.offer(END); // Wake a producer waiting for the consumer.
        stop(reader, () -> {
            try { source.cancel(); }
            finally {
                try { release(); } catch (IOException ignored) { /* Abandoned stream. */ }
            }
        });
    }
}
