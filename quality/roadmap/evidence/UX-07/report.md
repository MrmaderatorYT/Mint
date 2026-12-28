# UX-07 · Bounded workspace views

## Listing and graphs

`app/src/main/java/com/ccs/mint/ui/WorkspacePages.java` sets three independent per-page budgets. `WorkspaceActivity` uses them in the program, function and source-range listings, the call graph and the function CFG.

- A single listing request reads up to 1,025 rows. At most 1,024 rows are formatted for the RecyclerView. The extra address starts the next page only when inside the requested range. The previous page uses its recorded starting address. An exact fit has no empty continuation.
- The graph reader scans the native text without splitting the whole report into rows. It selects at most 512 nodes before constructing Android graph nodes. Each page draws up to 2,048 internal edges. Targets outside the page and excess edges are counted and excluded. A requested CFG address selects the page with its first matching block, even with overlapping blocks and sparse IDs.
- The shared control in `app/src/main/res/layout/workspace_pages.xml` shows the current range or page and any omitted outgoing edges. Previous and next are unavailable at their respective ends. An empty graph or failed lift has an on-screen explanation. Changing views clears handlers and prevents stale worker results from replacing the new pane.

The native graph interface still returns the full compact string. These limits bound Java rendering and graph layout, not native analysis or the size of that string. Page navigation uses native row order. Cross-page edges are not drawn.

## Verification

`app/src/test/java/com/ccs/mint/ui/WorkspacePagesTest.java` passed **5/5** with Java 17 and JUnit 4.13.2. It exercised unsigned listing boundaries and gaps, exact fits, duplicate addresses, a 6,657-node call graph over 14 pages, dangling links, overlapping CFG blocks on a later page, a 4,096-edge dense graph and failed or empty reports. Both English and Ukrainian resources and the layout XML parsed successfully.

The on-device release journey and search result checks are separate from this JVM run.

On the SM-T720 the optimized `pages` journey traversed listing pages 1 → 2 → 1 and graph nodes 1–512 → 513–1024 → 1–512. The broad byte search reported the first 500 matches. [Inputs and build](../phase-d-device.md).
