#pragma once

// Include this header immediately after the IDA SDK headers, before anything else.
//
// `pro.h` redefines a set of libc names as `dont_use_*` (strcpy, snprintf, getenv, wait, ...) to
// push plugins towards the q* wrappers. They are macros, so they also rewrite the *declarations*
// of the same names inside every standard header included afterwards: libstdc++ 15 declares
// `std::atomic<T>::wait()` and `<cstdio>` declares `snprintf`, so the rewritten declaration reads
// `dont_use_wait(...)` / `dont_use_snprintf(...)` and the translation unit fails to compile
// ("'struct std::atomic_flag' has no member named 'dont_use_wait'" on the Linux CI leg).
//
// Dropping the macros here keeps them out of the standard headers while the SDK's intent still
// holds where it matters: our own code never calls these functions (it uses qgetenv/qsnprintf and
// never strcpy/strtok), so nothing is hidden by this.
//
// `wait` is only poisoned by newer SDK revisions; `#undef` of an undefined name is harmless.

#undef strcpy
#undef stpcpy
#undef strncpy
#undef strcat
#undef strncat
#undef gets
#undef sprintf
#undef snprintf
#undef wsprintfA
#undef strcmpi
#undef strncmpi
#undef getenv
#undef setenv
#undef putenv
#undef strtok
#undef strlwr
#undef strupr
#undef wait
#undef waitid
#undef waitpid
