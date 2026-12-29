package com.ccs.mint.ui;

import android.content.ContentResolver;
import android.content.Context;
import android.net.Uri;
import android.os.DeadObjectException;
import android.provider.DocumentsContract;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.text.format.Formatter;

import com.ccs.mint.R;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/** The Android storage-provider half of project backup, restore and document
 * export: the destination they write through, and the error a user sees when
 * a provider denies access, fills up or goes away. */
final class ProjectTransfer {
    enum Failure { DENIED, FULL, DISCONNECTED, INCOMPLETE_ARCHIVE, NOT_KEPT, OTHER }

    /** A backup destination selected through the system picker, or a file path.
     * The backup confirms it is empty before opening it, so "w" suffices. */
    static ProjectArchive.Destination document(Context context, Uri uri) {
        return document(context, uri, "w", R.string.ws_backup_destination_failed);
    }

    /** An export destination, which may already hold data the user chose to
     * replace. Since Android 10, "w" opens a provider's file without O_TRUNC
     * (FileUtils.translateModeStringToPosix), so a shorter export would keep
     * the old tail; "wt" truncates, and the read-back catches a provider that
     * ignores it. */
    static ProjectArchive.Destination exportDocument(Context context, Uri uri) {
        return document(context, uri, "wt", R.string.ws_export_dest_failed);
    }

    /** Exports through the document transfer policy, staging in Mint's cache. */
    static void export(Context context, Uri uri, DocumentExport.Producer producer) throws IOException {
        export(context, uri, context.getCacheDir(), producer, ProjectArchive.Checkpoint.NONE);
    }

    static void export(Context context, Uri uri, File staging, DocumentExport.Producer producer,
                       ProjectArchive.Checkpoint checkpoint) throws IOException {
        DocumentExport.export(staging, exportDocument(context, uri), producer, new AtomicBoolean(), checkpoint);
    }

    private static ProjectArchive.Destination document(Context context, Uri uri, String writeMode, int unavailable) {
        final ContentResolver resolver = context.getContentResolver();
        return new ProjectArchive.Destination() {
            @Override public InputStream openRead() throws IOException { return resolver.openInputStream(uri); }

            @Override public OutputStream openWrite() throws IOException {
                OutputStream output = resolver.openOutputStream(uri, writeMode);
                if (output == null) throw new IOException(context.getString(unavailable));
                return new Synced(output);
            }

            @Override public boolean remove() {
                try {
                    if (ContentResolver.SCHEME_FILE.equals(uri.getScheme()) && uri.getPath() != null)
                        return new File(uri.getPath()).delete();
                    if (!ContentResolver.SCHEME_CONTENT.equals(uri.getScheme()) ||
                            !DocumentsContract.deleteDocument(resolver, uri)) return false;
                } catch (Exception | LinkageError unsupported) {
                    // Not a document provider, no delete support, no grant or no provider.
                    return false;
                }
                // deleteDocument also answers true when the call never reached a
                // live provider (ContentResolver.call swallows a dead binder) and
                // for a provider without document support. Only a document that
                // can no longer be opened counts; a real deletion also revokes
                // the grant, so a denial after it counts as removed too.
                try (InputStream still = resolver.openInputStream(uri)) {
                    return false;
                } catch (FileNotFoundException | SecurityException gone) {
                    return true;
                } catch (Exception | LinkageError unknown) {
                    return false;
                }
            }

            @Override public long available() {
                if (!ContentResolver.SCHEME_FILE.equals(uri.getScheme()) || uri.getPath() == null) return -1;
                File parent = new File(uri.getPath()).getParentFile();
                return parent == null ? -1 : parent.getUsableSpace();
            }
        };
    }

    /** Closing a provider stream does not report a failed flush: the descriptor
     * close is quiet. A sync before the close surfaces a full or lost provider
     * on paths that support it; a pipe or socket cannot sync and relies on the
     * read-back that follows. */
    private static final class Synced extends FilterOutputStream {
        Synced(OutputStream output) { super(output); }

        @Override public void write(byte[] data, int offset, int length) throws IOException {
            out.write(data, offset, length);
        }

        @Override public void close() throws IOException {
            try {
                out.flush();
                if (out instanceof FileOutputStream) {
                    try {
                        Os.fsync(((FileOutputStream) out).getFD());
                    } catch (ErrnoException failure) {
                        if (failure.errno != OsConstants.EINVAL && failure.errno != OsConstants.EROFS)
                            throw new IOException(failure.getMessage(), failure);
                    }
                }
            } finally {
                out.close();
            }
        }
    }

    static Failure classify(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SecurityException) return Failure.DENIED;
            if (cause instanceof ProjectArchive.IncompleteArchive) return Failure.INCOMPLETE_ARCHIVE;
            if (cause instanceof ProjectArchive.DestinationMismatch) return Failure.NOT_KEPT;
            if (cause instanceof DeadObjectException) return Failure.DISCONNECTED;
            if (cause instanceof ErrnoException) {
                int errno = ((ErrnoException) cause).errno;
                if (errno == OsConstants.ENOSPC || errno == OsConstants.EDQUOT) return Failure.FULL;
                if (errno == OsConstants.EACCES || errno == OsConstants.EPERM) return Failure.DENIED;
                if (errno == OsConstants.EPIPE || errno == OsConstants.ENOTCONN || errno == OsConstants.ECONNRESET ||
                        errno == OsConstants.ECONNABORTED || errno == OsConstants.EIO ||
                        errno == OsConstants.ENODEV || errno == OsConstants.ENXIO)
                    return Failure.DISCONNECTED;
            }
            if (cause.getCause() == cause) break;
        }
        // Some providers forward only the text of the remote errno.
        String text = String.valueOf(error.getMessage()).toUpperCase(Locale.ROOT);
        for (Throwable cause = error.getCause(); cause != null && cause != cause.getCause(); cause = cause.getCause())
            text += " " + String.valueOf(cause.getMessage()).toUpperCase(Locale.ROOT);
        if (text.contains("ENOSPC") || text.contains("EDQUOT") || text.contains("NO SPACE LEFT")) return Failure.FULL;
        if (text.contains("EPIPE") || text.contains("ENOTCONN") || text.contains("BROKEN PIPE")) return Failure.DISCONNECTED;
        return Failure.OTHER;
    }

    private static <T extends Throwable> T find(Throwable error, Class<T> type) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (type.isInstance(cause)) return type.cast(cause);
            if (cause.getCause() == cause) break;
        }
        return null;
    }

    private static String reason(Context context, Throwable error) {
        switch (classify(error)) {
            case DENIED: return context.getString(R.string.ws_transfer_denied);
            case FULL: return context.getString(R.string.ws_transfer_full);
            case DISCONNECTED: return context.getString(R.string.ws_transfer_disconnected);
            case NOT_KEPT: return context.getString(R.string.ws_transfer_not_kept);
            case INCOMPLETE_ARCHIVE: return context.getString(R.string.ws_restore_incomplete);
            default:
                Throwable cause = error;
                while ((cause instanceof ProjectArchive.IncompleteDestination || cause instanceof DocumentExport.Failed)
                        && cause.getCause() != null && cause.getCause() != cause)
                    cause = cause.getCause();
                return cause.getMessage() == null ? cause.toString() : cause.getMessage();
        }
    }

    /** The whole message for a failed backup; nothing was written unless it says so. */
    static String backupMessage(Context context, Throwable error) {
        ProjectArchive.InsufficientSpace space = find(error, ProjectArchive.InsufficientSpace.class);
        String reason;
        if (space != null) {
            reason = context.getString(R.string.ws_backup_insufficient_space,
                    Formatter.formatShortFileSize(context, space.required),
                    Formatter.formatShortFileSize(context, space.available));
        } else if (find(error, ProjectArchive.DestinationNotEmpty.class) != null) {
            reason = context.getString(R.string.ws_backup_new_destination);
        } else {
            reason = reason(context, error);
        }
        ProjectArchive.IncompleteDestination incomplete = find(error, ProjectArchive.IncompleteDestination.class);
        if (incomplete == null) return context.getString(R.string.ws_backup_failed, reason);
        return context.getString(incomplete.removed ? R.string.ws_backup_incomplete_removed
                : R.string.ws_backup_incomplete_left, reason);
    }

    /** Why the file of a project could not be written. What it held before is still there. */
    static String saveMessage(Context context, Throwable error) {
        ProjectArchive.InsufficientSpace space = find(error, ProjectArchive.InsufficientSpace.class);
        if (space == null) return classify(error) == Failure.DENIED ? context.getString(R.string.project_folder_denied) : reason(context, error);
        return context.getString(R.string.project_no_space,
                Formatter.formatShortFileSize(context, space.required),
                Formatter.formatShortFileSize(context, space.available));
    }

    /** The whole message for a failed export: why, then what the selected file
     * now holds. {@code failed} takes the reason and that outcome. */
    static String exportMessage(Context context, int failed, Throwable error) {
        ProjectArchive.InsufficientSpace space = find(error, ProjectArchive.InsufficientSpace.class);
        String reason = space == null ? reason(context, error)
                : context.getString(R.string.ws_export_insufficient_space,
                        Formatter.formatShortFileSize(context, space.required),
                        Formatter.formatShortFileSize(context, space.available));
        DocumentExport.Failed export = find(error, DocumentExport.Failed.class);
        int outcome;
        switch (export == null ? DocumentExport.Left.UNCHANGED : export.left) {
            case REMOVED: outcome = R.string.ws_export_removed; break;
            case INCOMPLETE: outcome = R.string.ws_export_left; break;
            case RESTORED: outcome = R.string.ws_export_restored; break;
            case OVERWRITTEN: outcome = R.string.ws_export_overwritten; break;
            default: outcome = R.string.ws_export_unchanged; break;
        }
        return context.getString(failed, reason, context.getString(outcome));
    }

    /** A failed restore never creates a project; the message says why. */
    static IOException restoreFailure(Context context, Throwable error) {
        return new IOException(context.getString(R.string.ws_restore_failed, reason(context, error)), error);
    }

    private ProjectTransfer() {}
}
