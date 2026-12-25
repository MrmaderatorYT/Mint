#pragma once

#include <capstone/capstone.h>

namespace mint {

/// The scalar extensions Mint decodes. The bit-manipulation ones are part of what the
/// Android toolchain emits by default for riscv64.
constexpr int kRelease09RiscVExtensions = CS_MODE_RISCV_C | CS_MODE_RISCV_A | CS_MODE_RISCV_FD;
constexpr int kRiscVExtensions = kRelease09RiscVExtensions | CS_MODE_RISCV_ZBA | CS_MODE_RISCV_ZBB | CS_MODE_RISCV_ZBS;

}  // namespace mint
