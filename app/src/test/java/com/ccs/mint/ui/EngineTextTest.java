package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import javax.xml.parsers.DocumentBuilderFactory;

/** The texts of the engine in the language of the user. */
public final class EngineTextTest {
    private static final EngineText TEXT = new EngineText(
            new String[]{"machine instructions", "functions", "(%s distinct opcodes)", "/* covers the first %s of %s functions */", "This function writes no memory.",
                    "/* %t: %t (%s) [analysis=%s] */", "partial", "Call signature is unverified", "entry=%x", "needed=%s", "the loop at %s has no end", "/* Control flow: %t */", "%s boundary: %s; %s remains available", "error"},
            new String[]{"інструкцій", "функцій", "(різних: %s)", "/* перші %s з %s */", "Записів немає.",
                    "/* %s: %s (%s) */", "частково", "сигнатуру не перевірено", "Точка входу: %s", "Бібліотеки: %s", "цикл на %s не має кінця", "/* Шлях: %s */", "коду немає (%1$s: %2$s)", "помилка"});

    @Test
    public void theNumbersStayInTheirColumn() {
        assertEquals("""
                інструкцій     1234
                функцій     16 / 16

                /* перші 1500 з 4000 */
                  (різних: 3)
                    7  fcvtzs
                """, TEXT.report("""
                machine instructions                 1234
                functions                        16 / 16

                /* covers the first 1500 of 4000 functions */
                  (3 distinct opcodes)
                    7  fcvtzs
                """));
    }

    @Test
    public void whatHasNoTranslationStaysAsItIs() {
        String code = "uint64_t main(void);\nfunctions();\nnew label                 7\n";
        assertEquals(code, TEXT.report(code));
        assertEquals("Записів немає.\n", TEXT.report("This function writes no memory.\n"));
        assertEquals("", TEXT.report(""));
    }

    /** The instructions are linked with the code by its lines, so none may appear or disappear. */
    @Test
    public void theCommentsKeepTheirLines() {
        String code = "/* partial: Call signature is unverified (0x476c) [analysis=abi profile=elf64 action=review-prototype] */\n/* another one */\n"
                + "int f(void) {\n    /* partial: Call signature is unverified (0x1) [analysis=abi] */\n    functions();\n}\n";
        assertEquals("/* частково: сигнатуру не перевірено (0x476c) */\n/* another one */\n"
                + "int f(void) {\n    /* partial: Call signature is unverified (0x1) [analysis=abi] */\n    functions();\n}\n", TEXT.comments(code));
    }

    @Test
    public void aPartCanBeATextOfTheEngineItself() {
        assertEquals("/* Шлях: the condition at 0x10 never changes; цикл на 0x20 не має кінця */",
                TEXT.comments("/* Control flow: the condition at 0x10 never changes; the loop at 0x20 has no end */"));
        assertEquals("/* помилка: коду немає (ir: insn[17] @0x38 return: slot 0 is missing) (0x10) */", TEXT.comments(
                "/* error: ir boundary: insn[17] @0x38 return: slot 0 is missing; the raw IR/SSA listing remains available (0x10) [analysis=ir profile=dex] */"));
        assertEquals("сигнатуру не перевірено", TEXT.phrase("Call signature is unverified"));
        assertEquals("another reason", TEXT.phrase("another reason"));
    }

    @Test
    public void anAddressIsHexadecimalAndNothingIsSaid() {
        assertEquals("Точка входу: 0x140001070\nБібліотеки: —", TEXT.report("entry=5368713328\nneeded="));
        assertEquals("Точка входу: other", TEXT.report("entry=other"));
    }

    @Test
    public void onlyTheFirstLineIsTheHeading() {
        assertEquals("(різних: 3)\n(3 distinct opcodes)", TEXT.heading("(3 distinct opcodes)\n(3 distinct opcodes)"));
        assertEquals("(різних: 3)", TEXT.heading("(3 distinct opcodes)"));
    }

    /** Both languages have a text for each one of the engine, and it can be filled in. */
    @Test
    public void everyTextIsTranslated() throws Exception {
        List<String> source = read("values", "engine_text_source");
        assertEquals("a text is there twice", source.size(), source.stream().distinct().count());
        for (String language : new String[]{"values", "values-uk"}) {
            List<String> texts = read(language, "engine_text");
            assertEquals(language, source.size(), texts.size());
            for (int i = 0; i < texts.size(); ++i) {
                int parts = source.get(i).split("%[stx]", -1).length - 1, used = texts.get(i).split("%(\\d\\$)?s", -1).length - 1;
                assertTrue(texts.get(i), used <= parts);
                String filled = String.format(texts.get(i), Stream.generate(() -> "x").limit(parts).toArray());
                assertTrue(filled, !filled.contains("%"));
            }
        }
    }

    /** A sentence that the engine has changed would show up in English without a sign that something is missing. */
    @Test
    public void theEngineStillWritesTheseTexts() throws Exception {
        String engine = engine();
        for (String text : read("values", "engine_text_source"))
            // The sources put a line together from its parts, and punctuation can belong to either of them.
            for (String part : text.split("%[stx]|: ")) {
                String words = part.replaceAll("^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "").replaceAll(" at$", "");
                assertTrue(text + " has «" + words + "»", engine.contains(words));
            }
    }

    private static String engine() throws IOException {
        StringBuilder out = new StringBuilder();
        for (String folder : new String[]{"src/main/cpp/mint", "src/main/cpp/jni"})
            try (Stream<Path> files = Files.walk(new File(folder).toPath())) {
                for (Path file : (Iterable<Path>) files.filter(path -> path.toString().matches(".*\\.(cpp|h)"))::iterator)
                    out.append(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
            }
        return out.toString().replaceAll("\"\\s*\"", "");
    }

    private static List<String> read(String language, String name) throws Exception {
        NodeList lists = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new File("src/main/res/" + language + "/engine_text.xml")).getElementsByTagName("string-array");
        List<String> out = new ArrayList<>();
        for (int i = 0; i < lists.getLength(); ++i) {
            if (!((Element) lists.item(i)).getAttribute("name").equals(name)) continue;
            NodeList items = ((Element) lists.item(i)).getElementsByTagName("item");
            for (int at = 0; at < items.getLength(); ++at) out.add(items.item(at).getTextContent().replaceAll("^\"|\"$", "").replace("\\'", "'"));
        }
        assertTrue(name, out.size() > 0);
        return out;
    }
}
