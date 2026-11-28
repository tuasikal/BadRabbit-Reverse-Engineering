# BadRabbit-Reverse-Engineering
Static binary analysis and PE32 triage documentation for BadRabbit

## Sample Metadata

* **File Name:** BadRabbit.exe
* **SHA-256:** 630325cac09ac3fab908f903e3b00d0dadd5fdaa0875ed8496fcbb97a558d0da
* **Format:** PE32 (x86, 32-bit, i386)
* **Subsystem:** Windows CUI
* **File Size:** 441899 bytes
* **Compile Timestamp:** Sat Oct 21 22:33:58 2017
* **Attributes:** canary true, nx true, overlay true, signed true, stripped false

## PE Sections

| Section | Offset | Size | Virtual Address | Virtual Size | Permissions |
| --- | --- | --- | --- | --- | --- |
| .text | 0x00000400 | 0x3000 | 0x00401000 | 0x3000 | -r-x |
| .rdata | 0x00003400 | 0x3200 | 0x00404000 | 0x4000 | -r-- |
| .data | 0x00006600 | 0x200 | 0x00408000 | 0x1000 | -rw- |
| .rsrc | 0x00006800 | 0x7200 | 0x00409000 | 0x8000 | -r-- |
| .reloc | 0x0000da00 | 0x400 | 0x00411000 | 0x1000 | -r-- |

## Notable Imports

* **KERNEL32.dll:** CreateFileW, ReadFile, WriteFile, GetFileSize, CloseHandle, CreateProcessW, TerminateProcess, GetSystemDirectoryW, GetModuleFileNameW, GetModuleHandleW, GetCommandLineW, HeapAlloc, HeapFree, GetProcessHeap, lstrcatW, ExitProcess, GetCurrentProcess, UnhandledExceptionFilter, SetUnhandledExceptionFilter
* **USER32.dll:** wsprintfW
* **SHELL32.dll:** CommandLineToArgvW
* **msvcrt.dll:** wcsstr, memcpy, free, malloc

## Static Triage Notes

* The binary is a 32-bit console PE32 executable compiled in October 2017 with an active overlay and signature flag present.
* The .rsrc section has a relatively large size (0x7200 bytes) compared to code and data sections, warranting further inspection of embedded resources.
* File I/O and process creation APIs (CreateFileW, ReadFile, WriteFile, CreateProcessW) alongside command-line parsing indicate staged execution or child process invocation behavior.
