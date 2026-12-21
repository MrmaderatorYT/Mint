/* Minimal freestanding <string.h> for the Linux corpus builds.
 *
 * The Linux samples are linked without a glibc sysroot on purpose: the
 * headers below only declare what the sample sources call, and the call
 * stays undefined in the shared object exactly as a real libc call would.
 * The Android samples keep using the NDK sysroot headers. */
#ifndef MINT_CORPUS_LINUX_STRING_H
#define MINT_CORPUS_LINUX_STRING_H

int memcmp(const void *left, const void *right, unsigned long length);

#endif
