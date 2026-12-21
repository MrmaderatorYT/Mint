package com.ccs.mint.ui;

import org.json.JSONObject;
import org.junit.Test;

import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.Assert.*;

/**
 * The UI status and limit text must be the matrix text, not a paraphrase.
 *
 * <p>Every assertion reads {@code docs/production/support-matrix.json} itself, so
 * a cell whose wording changes fails here instead of shipping a stale sentence.
 * The negative cases are the ones that used to read like full support: a
 * production cell with an experimental operation, the unsupported Windows ARM64
 * ABI under a PE32+ ARM64 row (BLK-06), and a tuple with no row at all.
 */
public final class SupportMatrixTest {

    private static File matrixFile() {
        File dir = new File(System.getProperty("user.dir"));
        while (dir != null && !new File(dir, "docs/production/support-matrix.json").isFile()) dir = dir.getParentFile();
        assertNotNull("support-matrix.json not found above " + System.getProperty("user.dir"), dir);
        return new File(dir, "docs/production/support-matrix.json");
    }

    private static SupportMatrix matrix() throws Exception {
        try (FileInputStream source = new FileInputStream(matrixFile())) {
            return SupportMatrix.parse(source);
        }
    }

    /** The committed file as JSON, for checking that the parser kept its words. */
    private static JSONObject json() throws Exception {
        return new JSONObject(new String(Files.readAllBytes(matrixFile().toPath()), StandardCharsets.UTF_8));
    }

    private static JSONObject profile(String id) throws Exception {
        JSONObject profiles = json().getJSONArray("profiles").optJSONObject(0);
        for (int index = 0; index < json().getJSONArray("profiles").length(); ++index) {
            JSONObject row = json().getJSONArray("profiles").getJSONObject(index);
            if (row.getString("id").equals(id)) return row;
        }
        throw new AssertionError("no profile " + id + " next to " + profiles);
    }

    private static String limits(String capability) throws Exception {
        return json().getJSONObject("capabilities").getJSONObject(capability).getString("limits");
    }

    @Test public void productionCellQuotesTheMatrixVerbatim() throws Exception {
        SupportMatrix matrix = matrix();
        SupportMatrix.Row row = matrix.resolve("ELF64", "x86-64", "little");
        assertNotNull(row);
        assertEquals("elf64-x64", row.id);
        assertEquals("sysv64", row.abis.get(0));

        String details = matrix.details(row);
        assertTrue(details.contains("elf64-x64"));
        // The status sentence and the limit text are the file's, character for character.
        assertTrue(details.contains("production: " + matrix.contractText("production")));
        assertTrue(details.contains("load [production]: " + limits("elf64_load")));
        assertTrue(details.contains(row.cellText()));
    }

    @Test public void productionCellWithAnExperimentalOperationDoesNotReadAsFull() throws Exception {
        SupportMatrix matrix = matrix();
        SupportMatrix.Row row = matrix.resolve("ELF64", "aarch64", "little");
        assertNotNull(row);
        assertTrue(row.isProduction());

        SupportMatrix.Op interpreter = row.operation("interpreter");
        assertNotNull(interpreter);
        assertEquals("experimental", interpreter.status);
        String details = matrix.details(row);
        // The production sentence is present, but so is the experimental one with
        // the exact bound that makes the difference visible.
        assertTrue(details.contains("experimental: " + matrix.contractText("experimental")));
        assertTrue(details.contains("interpreter [experimental]: " + interpreter.limits));
        assertTrue(interpreter.limits.contains("harness"));
    }

    @Test public void windowsArm64AbiIsReportedUnsupportedInsideALoadableRow() throws Exception {
        SupportMatrix matrix = matrix();
        SupportMatrix.Row row = matrix.resolve("PE32+", "aarch64", "little");
        assertNotNull(row);
        assertEquals("pe32plus-a64", row.id);
        SupportMatrix.Op storage = row.operation("typed_abi_storage");
        assertNotNull(storage);
        assertEquals("unsupported", storage.status);

        String details = matrix.details(row);
        assertTrue(details.contains("unsupported: " + matrix.contractText("unsupported")));
        assertTrue(details.contains("typed_abi_storage [unsupported]: " + storage.limits));
        // The Windows64 ABI matcher is x86-64 only (BLK-06); the text must say so.
        assertTrue(storage.limits.contains("x86-64 only"));

        String status = SupportMatrix.statusLine(row, "PE32+", "aarch64", null);
        assertTrue(status.contains("pe32plus-a64"));
        assertTrue(status.contains("secondary"));
        assertFalse(status.contains("complete"));
        assertFalse(status.contains("full"));
    }

    @Test public void unlistedTupleKeepsTheDefaultClauseInsteadOfAGuess() throws Exception {
        SupportMatrix matrix = matrix();
        assertNull(matrix.resolve("PE32", "aarch64", "little"));

        String details = matrix.details(null);
        assertTrue(details.contains(matrix.unlistedClause()));
        assertTrue(details.contains(matrix.unlistedLimits()));
        assertTrue(matrix.unlistedClause().contains("are unsupported"));

        String status = SupportMatrix.statusLine(null, "PE32", "aarch64", null);
        assertTrue(status.contains("no matrix row"));
        assertFalse(status.contains("production"));
    }

    @Test public void byteOrderSelectsTheRowAndArm64IsAnAlias() throws Exception {
        SupportMatrix matrix = matrix();
        assertEquals("elf64-a64-le", matrix.resolve("ELF64", "arm64", "little").id);
        assertEquals("elf64-a64-be", matrix.resolve("ELF64", "aarch64", "big").id);
        assertNull("AArch64 big-endian has no x86 row", matrix.resolve("ELF64", "x86-64", "big"));
    }

    @Test public void rowKeepsStatusesApartInsteadOfOneVerdictForTheCell() throws Exception {
        SupportMatrix matrix = matrix();
        SupportMatrix.Row row = matrix.resolve("raw", "x86-64", "little");
        assertNotNull(row);
        assertEquals("raw-x64", row.id);
        // A raw row is production_1_0, yet only some of its operations are.
        assertEquals("production", row.operation("decompile").status);
        assertEquals("experimental", row.operation("assembler").status);
        assertEquals(profile("raw-x64").getString("scope"), row.scope);
    }
}
