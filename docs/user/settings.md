# Settings and battery rules

Status of this page is `mixed`. The settings screen, typography, power preferences
and rule simulator were exercised on a Samsung SM-T720 in a separate debug install.
Refresh rate requests depend on the display and Android policy. Battery life has
not been measured.

Tap the gear on the start screen or open **Project actions → Settings** in a
workspace. Preferences are local to this installation and apply across projects.
**Reset** asks for confirmation before restoring the defaults and removing
all rules. Your projects and language stay unchanged.

## Appearance and code

**Appearance** offers System, Light, Dark and OLED (black background), five
accent colors, English and Ukrainian, a choice of fonts and reduced motion.
Text scale adjusts the system text size by 85–140%.

**Code** previews the font, size (10–22 sp), bold weight, spacing (100–160%),
highlighting and long line wrapping. Compact rows reduce vertical padding in
lists. Code changes affect presentation only.

## Power

| Profile | Effect while using Mint |
| --- | --- |
| Follow Android | Switches between Balanced and Battery saver with Android Battery Saver. |
| Balanced | Uses the default display refresh rate and regular progress updates. |
| Battery saver | Prefers a lower display refresh rate, reduces animation, updates progress less often and lets the screen sleep. |
| Performance | Requests the fastest supported refresh rate at the current resolution and updates progress more frequently. |

The workspace can keep the display awake always or only when plugged in.
Battery saver takes priority over both choices. You can specify a workspace
brightness in Battery saver or leave it at System. A percentage sets a fixed
brightness, so choose a value below your usual level to save power.
These choices leave Android settings and analysis results unchanged.

## Rules

Open **Rules** and tap **New rule** or choose a template. Set a battery
comparison, a power condition or both. When both are set, both must match.
Plugged in includes a full battery on external power. Charging requires
Android to report active charging.

Choose a profile, a theme or both and tap **Save**. The first enabled match
wins. Other rules do not supply missing actions. An unchanged field keeps
your manual preference. The menu beside each rule lets you change priority,
edit or delete it. You can keep up to 32 rules and pause them together.

For example, put these rules in this order.

| Priority | Condition | Profile |
| --- | --- | --- |
| 1 | Exactly 100% | Performance |
| 2 | Above 50% | Balanced |
| 3 | At most 20% | Battery saver |

At 100% both of the first two conditions match, so the order matters.
At 50% none match and your manual settings apply. **Test rules** lets you
try these boundaries, charging states and Android Battery Saver without
changing the device or saving anything.

Mint checks conditions while it is visible and when you return. It runs no
background service for rules. A theme change can wait until the current
dialog closes or work in the workspace finishes.
