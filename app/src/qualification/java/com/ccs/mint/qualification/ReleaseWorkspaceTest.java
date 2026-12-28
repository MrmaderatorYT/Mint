package com.ccs.mint.qualification;

import android.app.Instrumentation;
import android.app.UiAutomation;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import com.ccs.mint.provider.FaultDocuments;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.accessibility.AccessibilityNodeInfo;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.function.Predicate;

import static org.junit.Assert.*;

/** Black-box actions against the minified APK. Never access a normal Mint installation. */
public final class ReleaseWorkspaceTest extends Instrumentation {
    private static final String PACKAGE = "com.ccs.mint.phasequal";
    private Context app;
    private UiAutomation ui;
    private Bundle args;

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        args = arguments;
        start();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            app = getTargetContext();
            ui = getUiAutomation();
            journey();
            result.putString("stream", "PASS " + args.getString("journey", "project"));
            finish(android.app.Activity.RESULT_OK, result);
        } catch (Throwable failure) {
            result.putString("stream", "FAIL " + android.util.Log.getStackTraceString(failure));
            finish(android.app.Activity.RESULT_CANCELED, result);
        }
    }

    private static AccessibilityNodeInfo find(AccessibilityNodeInfo node, Predicate<AccessibilityNodeInfo> match) {
        if (node == null || !PACKAGE.equals(String.valueOf(node.getPackageName()))) return null;
        if (node.isVisibleToUser() && match.test(node)) return node;
        for (int i = 0; i < node.getChildCount(); ++i) {
            var result = find(node.getChild(i), match);
            if (result != null) return result;
        }
        return null;
    }

    private static String label(AccessibilityNodeInfo node) {
        return node.getText() != null ? node.getText().toString() : String.valueOf(node.getContentDescription());
    }

    private AccessibilityNodeInfo await(String what, Predicate<AccessibilityNodeInfo> match) {
        long until = SystemClock.uptimeMillis() + 9000;
        do {
            var root = ui.getRootInActiveWindow();
            var result = find(root, match);
            if (result != null) return result;
            var notice = find(root, n -> label(n).equals("Got it"));
            if (notice != null) notice.performAction(AccessibilityNodeInfo.ACTION_CLICK);
            SystemClock.sleep(80);
        } while (SystemClock.uptimeMillis() < until);
        StringBuilder visible = new StringBuilder();
        find(ui.getRootInActiveWindow(), n -> {
            String s = label(n);
            if (visible.length() < 650 && !s.equals("null")) visible.append(s, 0, Math.min(s.length(), 50)).append("|");
            return false;
        });
        throw new AssertionError("Missing " + what + " in test workspace " + visible);
    }

    private static void click(AccessibilityNodeInfo n) {
        while (n != null && !n.isClickable()) n = n.getParent();
        assertNotNull("No clickable ancestor", n);
        assertTrue("Disabled " + label(n), n.isEnabled());
        assertTrue("Click " + label(n), n.performAction(AccessibilityNodeInfo.ACTION_CLICK));
        SystemClock.sleep(280);
    }

    private void tap(String title) {
        click(await(title, n -> title.equalsIgnoreCase(label(n)) || title.contentEquals(
                String.valueOf(n.getContentDescription()))));
    }
    private void pane(String title, boolean forward) {
        for (int attempt = 0; attempt < 4; ++attempt) {
            var root = ui.getRootInActiveWindow();
            var tab = find(root, n -> title.equalsIgnoreCase(label(n)));
            if (tab != null) {
                click(tab);
                return;
            }
            var nav = find(root, n -> (PACKAGE + ":id/nav").equals(n.getViewIdResourceName()));
            if (nav != null) nav.performAction(forward ? AccessibilityNodeInfo.ACTION_SCROLL_FORWARD
                    : AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD);
            SystemClock.sleep(380);
        }
        tap(title);
    }

    private void button(String id) {
        click(await(id, n -> (PACKAGE + ":id/" + id).equals(n.getViewIdResourceName()) && n.isEnabled()));
    }
    private void see(String part) { await(part, n -> label(n).contains(part)); }
    private void edit(String value) {
        var field = await("input", AccessibilityNodeInfo::isEditable);
        Bundle bundle = new Bundle();
        bundle.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value);
        assertTrue(field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, bundle));
    }
    private void tool(String group, String action) {
        button("project_actions");
        tap(group);
        // A section can extend below the fold at large fonts and in landscape.
        for (int i = 0; i < 4; i++) {
            var root = ui.getRootInActiveWindow();
            if (find(root, n -> action.equals(label(n))) != null) break;
            var scroll = find(root, AccessibilityNodeInfo::isScrollable);
            if (scroll != null) scroll.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD);
            SystemClock.sleep(240);
        }
        tap(action);
    }
    private void search(String query, String result) {
        tool("Navigate", "Global search");
        edit(query);
        tap("Search");
        click(await(result, n -> label(n).contains(result) && label(n).startsWith("0x")));
    }
    private void annotate(String action, String value) {
        tool("Edit", "Edit current address");
        tap(action);
        edit(value);
        tap("Save");
    }

    private void document(String action, Uri chosen, Runnable choose) {
        // Supply only the system picker's result. Mint still consumes the real
        // provider grant, reads the document and verifies written bytes.
        IntentFilter filter = new IntentFilter(action);
        filter.addCategory(Intent.CATEGORY_OPENABLE);
        try {
            filter.addDataType("*/*");
        } catch (IntentFilter.MalformedMimeTypeException impossible) {
            throw new AssertionError(impossible);
        }
        var response = new ActivityResult(android.app.Activity.RESULT_OK, new Intent().setData(chosen));
        var monitor = addMonitor(filter, response, true);
        try {
            choose.run();
            long deadline = SystemClock.uptimeMillis() + 6000;
            while (monitor.getHits() == 0 && SystemClock.uptimeMillis() < deadline) SystemClock.sleep(50);
            assertEquals("Expected exactly one document request", 1, monitor.getHits());
        } finally {
            removeMonitor(monitor);
        }
    }

    private void paging() {
        pane("Disasm", false);
        see("Page 1 ·");
        button("page_next");
        see("Page 2 ·");
        button("page_previous");
        see("Page 1 ·");
        pane("CFG", true);
        see("Nodes 1–512");
        button("page_next");
        see("Nodes 513–1024");
        button("page_previous");
        see("Nodes 1–512");
        tool("Navigate", "Global search");
        edit("bytes: 00");
        tap("Search");
        see("First 500 matches");
        tap("Close");
    }

    private void raw(boolean reopened) {
        byte[] bytes = {(byte) 0xe0, 0, (byte) 0x80, (byte) 0xd2, (byte) 0xc0, 3, 0x5f, (byte) 0xd6};
        Uri input = FaultDocuments.create(app, "lesson-raw.bin", bytes);
        try {
            button("open_another");
            tap("Raw binary — built-in or loaded plugin decoder");
            click(await("ARM64", n -> label(n).contains("AArch64") && label(n).contains("64-bit")));
            see("Big-endian data");
            document(Intent.ACTION_OPEN_DOCUMENT, input, () -> tap("Choose file"));
            see("lesson-raw.bin");
            search("0x1000", "address");
            see("00001000");
            if (!reopened) annotate("Comment", "raw marker");
            see("raw marker");
        } finally {
            FaultDocuments.delete(app, input);
        }
    }

    private void rejectReplacement() {
        Uri invalid = FaultDocuments.create(app, "incomplete.elf", new byte[]{0x7f, 69, 76, 70});
        try {
            button("open_another");
            document(Intent.ACTION_OPEN_DOCUMENT, invalid, () -> tap("Auto-detect native ELF / PE / Mach-O"));
            see("Opening failed");
            tap("OK");
            see("qualification.elf");
            search("add_wide", "function add_wide");
            see("00004848");
        } finally {
            FaultDocuments.delete(app, invalid);
        }
    }

    private void patch(boolean reopened) {
        search("0x4848", "address");
        if (!reopened) {
            see("28 00 40 f9");
            annotate("Patch hex bytes — 1f 20 03 d5", "1f 20 03 d5");
            see("Patch comparison");
            see("28 00 40 f9");
            see("1f 20 03 d5");
            tap("Undo this patch");
            see("28 00 40 f9");
            tool("Edit", "Redo edit");
        }
        see("1f 20 03 d5");
        tool("Project & files", "Reanalyze");
        see("1f 20 03 d5");
    }

    private void validation() {
        search("0x4848", "address");
        annotate("Comment", "preserved note");
        annotate("Bookmark", "review point");
        see("review point");
        tool("Edit", "Edit current address");
        tap("Define function entry — code");
        see("arm64");
        see("Current range");
        see("nearby function boundaries");
        edit("unsupported");
        tap("Save");
        see("function seed requires");
        tap("OK");
        see("review point");
        annotate("Define data — type expression or cstring", "NotARealType");
        see("invalid/oversized data type");
        tap("OK");
        search("preserved note", "comment:");
        see("00004848");
        see("review point");
    }

    private void assembly() {
        search("0x4848", "address");
        tool("Edit", "Assemble patch at current address");
        edit("nop\nnop");
        tap("Preview");
        see("Confirm assembly patch");
        see("arm64");
        see("instruction before the edit");
        see("beyond the first instruction");
        see("28 00 40 f9");
        tap("Apply patch");
        see("Patch comparison");
        see("1f 20 03 d5 1f 20 03 d5");
        tap("Undo this patch");
        see("28 00 40 f9");
    }

    private void history() {
        search("0x47c0", "address");
        see("000047c0");
        search("0x4848", "address");
        see("00004848");
        tool("Project & files", "Reanalyze");
        see("00004848");
        sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK);
        see("000047c0");
        tool("Navigate", "Navigate forward");
        see("00004848");
        pane("Pseudo-C", true);
        see("add_wide(");
    }

    private void dispatch() {
        search("0x126a", "address");
        click(await("case branch", n -> label(n).startsWith("0000126a")));
        see("00001290");
        search("0x1250", "address");
        pane("CFG", true);
        await("control flow graph", n -> (PACKAGE + ":id/graph").equals(n.getViewIdResourceName()));
        pane("IR", false);
        see("0x1250");
        see("0x126a");
        pane("Pseudo-C", true);
        see("switch (");
        see("case 0");
        Uri destination = FaultDocuments.create(app, "switch.txt", null);
        try {
            document(Intent.ACTION_CREATE_DOCUMENT, destination, () ->
                    tool("Project & files", "Export Pseudo-C report"));
            see("Pseudo-C report exported");
            String saved = new String(FaultDocuments.stored(app, destination),
                    java.nio.charset.StandardCharsets.UTF_8);
            assertTrue(saved.contains("pic_tail_switch"));
            assertTrue(saved.contains("case 0"));
            assertTrue(saved.contains("case 5"));
        } finally {
            FaultDocuments.delete(app, destination);
        }
    }

    private void table(boolean reopened) {
        if (!reopened) {
            search("0x22c", "address");
            annotate("Patch hex bytes — 1f 20 03 d5", "40 10 00 00");
            see("Patch comparison");
            see("3b 10 00 00");
            see("40 10 00 00");
            tap("Undo this patch");
            search("bytes: 3b 10 00 00 4f 10", "byte pattern");
            tool("Edit", "Redo edit");
        }
        search("bytes: 40 10 00 00 4f 10", "byte pattern");
        search("0x1250", "address");
        pane("Pseudo-C", true);
        see("case 0");
        String text = label(await("changed switch", n -> label(n).contains("case 0")));
        assertTrue(text.contains("0x65"));
        assertFalse(text.contains("return a_rsi + 0xb;"));
        tool("Project & files", "Reanalyze");
        assertEquals(text, label(await("rebuilt switch", n -> label(n).contains("case 0"))));
    }

    private void journey() throws Exception {
        assertEquals(PACKAGE, app.getPackageName());
        var info = ui.getServiceInfo();
        info.flags |= android.accessibilityservice.AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
        ui.setServiceInfo(info);
        String mode = args.getString("journey", "project");
        boolean paging = mode.equals("pages");
        boolean patch = mode.startsWith("patch");
        boolean switchInput = mode.equals("switch") || mode.startsWith("table");
        String file = patch ? "edit.elf" : paging ? "pages.elf" : mode.equals("project") || mode.equals("reopen")
                ? "project.elf" : "qualification.elf";
        File input = new File(app.getCacheDir(), switchInput ? "dispatch.elf" : file);
        if (!mode.equals("reopen") && !mode.endsWith("-reopen")) {
            try (InputStream stream = switchInput ? getContext().getAssets().open("switch.elf")
                    : paging ? getContext().getAssets().open("pages.elf")
                    : app.getAssets().open("libmintdemo.so")) {
                Files.copy(stream, input.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
            // ELF readers ignore trailing bytes. Use a fresh import identity for
            // each independent exercise, preserving it for the cold-start leg.
            Files.write(input.toPath(), java.util.UUID.randomUUID().toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                    java.nio.file.StandardOpenOption.APPEND);
        }
        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.fromFile(input))
                .setClassName(PACKAGE, "com.ccs.mint.ui.WorkspaceActivity")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        app.startActivity(intent);
        see("Functions");
        if ("history".equals(mode)) { history(); return; }
        if ("validation".equals(mode)) { validation(); return; }
        if ("assembly".equals(mode)) { assembly(); return; }
        if ("switch".equals(mode)) { dispatch(); return; }
        if (mode.startsWith("table")) { table(mode.equals("table-reopen")); return; }
        if (paging) { paging(); return; }
        if ("reject".equals(mode)) { rejectReplacement(); return; }
        if ("capabilities".equals(mode)) {
            tool("Automate & debug", "External debugger");
            see("Connect a debugger first");
            assertFalse(await("Read registers", n -> label(n).equals("Read registers")).isEnabled());
            return;
        }
        if (mode.startsWith("raw")) { raw(mode.equals("raw-reopen")); return; }
        if (patch) {
            patch(mode.equals("patch-reopen"));
            Uri destination = FaultDocuments.create(app, "edited.elf", null);
            try {
                document(Intent.ACTION_CREATE_DOCUMENT, destination, () ->
                        tool("Project & files", "Export patched copy"));
                see("Patched copy exported");
                byte[] expected = Files.readAllBytes(input.toPath());
                assertEquals(0x28, expected[0x848] & 255);
                System.arraycopy(new byte[]{0x1f, 0x20, 3, (byte) 0xd5}, 0, expected, 0x848, 4);
                assertArrayEquals(expected, FaultDocuments.stored(app, destination));
            } finally {
                FaultDocuments.delete(app, destination);
            }
            return;
        }
        if ("backup".equals(mode)) {
            Uri destination = FaultDocuments.create(app, "backup.mint", null);
            try {
                search("0x4848", "address");
                annotate("Comment", "archive marker");
                document(Intent.ACTION_CREATE_DOCUMENT, destination,
                        () -> tool("Project & files", "Back up complete project"));
                see("Project backed up");
                tap("OK");
                assertTrue(FaultDocuments.stored(app, destination).length > 0);
                annotate("Comment", "changed after backup");
                document(Intent.ACTION_OPEN_DOCUMENT, destination,
                        () -> tool("Project & files", "Restore project archive"));
                see("archive marker");
            } finally {
                FaultDocuments.delete(app, destination);
            }
            return;
        }
        if ("reopen".equals(mode)) {
            search("saved daily note", "comment:");
            see("00004848");
            pane("Pseudo-C", true);
            see("daily_total(");
            see("uint64_t");
            return;
        }
        search("archive", "string archive");
        search("add_wide", "function add_wide");
        see("00004848");
        pane("Xrefs", true);
        pane("Pseudo-C", false);
        see("add_wide(");
        pane("IR", false);
        pane("CFG", true);
        pane("Disasm", false);
        see("00004848");
        annotate("Rename symbol", "daily_total");
        annotate("Comment", "saved daily note");
        annotate("Function prototype: uint64_t(int32_t count, void* buffer)", "uint64_t(uint32_t a, uint32_t b)");
        pane("Pseudo-C", false);
        see("daily_total(");
        see("uint64_t");
    }
}
