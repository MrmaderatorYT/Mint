# Call-input binding contract

Roadmap: ABI-02. Source: `app/src/main/cpp/mint/analysis/interprocedural_prototypes.cpp`,
`app/src/main/cpp/mint/analysis/abi_model.cpp`.
Suites: `interprocedural_prototypes`, `aapcs_aggregate_storage`.

Binding is the statement "this call passes parameter *n* of that callee". It is the weakest link in
every downstream type, pseudo-C and tail-call decision, so it is allowed to fail open: an unproven
position is reported as unproven instead of being filled with whatever the register happens to hold.

## Proof obligation

A call input binds a callee parameter only when all three agree with the declared convention:

| Part | Proof |
| --- | --- |
| Storage | The value lives in exactly the register the convention assigns to that position, or in a store into exactly that caller SP displacement. |
| Value | A definition reaches the call on the audited path. A call clobber nobody can size, an intrinsic and an unrepresentable write are values without proof. |
| Width | The proven width equals the slot width, or the parameter itself only demands as many bytes as the value supplies (a byte argument). |

Both halves read the same slot table (`abiArgumentSlots`), so a proof cannot be checked against a
register the placement never uses. `AbiSlotLayout` is that table: register byte offsets for register
positions, caller SP offsets (return address and Windows shadow space included) for stack positions.

## Reported states

`PrototypeBindingState` is reported per call argument and per callee position:

- `kNoBinding` — no call input mentions the position.
- `kUnproven` — something reaches the slot, but a part of the obligation is missing. The reason string
  names the missing part.
- `kProven` — all three parts agree.

An unproven input keeps its ABI position but neither widens the callee parameter nor constrains the
caller's own signature. A single unproven input therefore holds its callee position at `kUnproven`
even when other callers proved it.

## What stays unproven, on purpose

- **Register number alone.** A preceding call clobbers `x0`/`rdi`, so the next call's `x0` holds a value
  whose width nothing established. The position matches; the binding does not.
- **Width mismatch.** A 32-bit write in a 64-bit slot with a 64-bit parameter. The upper bytes are
  simply not written.
- **Neighbouring storage.** A store at `SP+16` is not the `SP+8` argument.
- **Stack slots outside the call block.** A store further up the dominator chain needs every other
  path to be shown to store the same slot; that is not proven yet, so cross-block stack inputs stay
  unproven.
- **Unsupported input.** A touched slot with no SSA definition (the intrinsic barrier) is unproven
  rather than attributed to the nearest earlier write.

## Fallbacks

- An untouched slot is proven: the caller's own register still holds what the ABI handed it, so the
  position is real even before a definition exists for it.
- Only register slots and a bounded tail of eight stack positions are published. A parameter beyond
  that bound is absent, not guessed.
- Windows targets keep the SysV64 default for inference (`windows64` is reachable through an explicit
  prototype only); the slot table already carries the Windows order, offsets and shadow space.
- Variadic unnamed arguments are still not modelled.

## Effect on output

`Session::interproceduralText` prints `[proven binding]`, `[unproven binding]` or `[no call input]` per
ABI position and, in its call section, the reason a position stayed unproven. Pseudo-C parameters are
unchanged by this task: inference feeds the prototype report, and a binding that used to look complete
now shows its missing proof instead of silently widening a signature.
