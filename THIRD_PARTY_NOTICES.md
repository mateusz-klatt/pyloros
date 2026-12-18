# Third-party notices

This distribution of `pylorosctl` or `libpyloros` may statically link or bundle
components from the following third-party projects.

## OpenSSL

- Project: OpenSSL 3.0 or newer (`libcrypto`, `libssl`)
- Homepage: https://www.openssl.org/
- License: Apache License 2.0 (https://www.openssl.org/source/license.html)

See the accompanying `LICENSE` file for the full text of the Apache License,
Version 2.0.

## Microsoft C++ runtime (Windows binaries only)

`pylorosctl.exe` and `pyloros.dll` statically link the Microsoft Visual C++
runtime and the Microsoft C++ Standard Library.

- Project: Microsoft C++ Standard Library
- Homepage: https://github.com/microsoft/STL
- License: Apache License 2.0 with LLVM exception
  (https://github.com/microsoft/STL/blob/main/LICENSE.txt)

Its code for threads, mutexes and condition variables carries this notice:

> (c) Copyright William E. Kempf 2001
>
> Permission to use, copy, modify, distribute and sell this software and its
> documentation for any purpose is hereby granted without fee, provided that the
> above copyright notice appear in all copies and that both that copyright notice
> and this permission notice appear in supporting documentation. William E. Kempf
> makes no representations about the suitability of this software for any purpose.
> It is provided "as is" without express or implied warranty.
