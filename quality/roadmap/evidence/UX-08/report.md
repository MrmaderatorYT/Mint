# UX-08 · Reading and navigating the Android workspace

## Test coverage

The AndroidJUnitRunner class `com.ccs.mint.ui.WorkspaceAccessDeviceTest` lives in
`app/src/androidTest/java/com/ccs/mint/ui/WorkspaceAccessDeviceTest.java`. It uses the
production workspace layout, patch preview formatter, settings and graph widget with synthetic
text and a single graph node. It does not open a user project or change system preferences.

| Test | Observable behavior |
| --- | --- |
| `bilingualWorkspaceAndPreviewAtLargeScale` | Measures the workspace at 360 × 640 and 640 × 360 dp in Ukrainian and English, in both light and dark themes, at 140% font scale. Checks the localized action labels, focusability, live region, status and cancel text for clipping, and status text contrast against the surface at a minimum of 4.5 to 1. The 22 sp patch preview must retain all 16 hex digits of an address and the tail of a long mixed-language name. The last instruction must fit and be reachable at the end of a scroll. |
| `touchScrollKeyboardSelectionAndLocalCopy` | Swipes an attached patch preview in a dialog. Starts with a collapsed selection, injects Ctrl+A and checks the complete selection, then selects the address. Requires the Android accessibility Copy action and checks the selected text in a private `ClipData` object. |
| `twoFingerZoomEnlargesTheRenderedNode` | Delivers synthetic two-pointer touch events to `GraphView`. Measures the actual rendered node before and after and requires growth of more than 20%. |

## Verification

The Android SDK 36 debug instrumentation build succeeded. On the SM-T720 with Android 15
all three new tests passed, including all eight layout combinations. The first zoom run sampled
the middle row before the pinch, where the layer layout left only the gap below the node.
The revised fixture calls `GraphView.focus(1)` to put the node at the pinch midpoint before
measuring its width. The repeat confirmed that the rendered node enlarged.

The three passing cases were tests 66–68 of the 68-test run. Two separate cases failed in
that run. Patch review could not resolve `nativeInstructionWidth` and the return from settings
reported the system theme instead of OLED. The three new checks do not establish that either
of those flows works.

The previous isolated 63-test run on the same tablet included 8 passing settings cases,
4 code navigation cases and 2 patch review cases. They cover the 125% scale setting in
Ukrainian, theme changes, recreation, navigation links with colors disabled and the patch
comparison view.

## Limits

Local orientation overrides exercise measurement at different aspect ratios. They do not rotate
the physical tablet. Ctrl+A is an injected key event. A physical keyboard was unavailable.
The test never writes the global clipboard and does not exercise cross-app paste. It checks
specific labels, status text and the preview, leaving full screen-reader navigation, the
remaining messages and the six end-to-end release journeys as separate acceptance checks.
