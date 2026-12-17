import "pe"
import "math"

rule dbgdetect_funcs_hardened
{
    meta:
        author       = "AlienVault Labs (hardened)"
        type         = "info"
        severity     = 2
        description  = "Debugger-detection API references corroborated by PE structure and anti-analysis context"
        disclaimer   = "Weak signal only. Not a standalone malware verdict."

    strings:
        // --- Anti-debug API names (ASCII) ---
        $f1  = "IsDebuggerPresent"              ascii wide
        $f2  = "OutputDebugString"              ascii wide
        $f3  = "ZwQuerySystemInformation"       ascii wide
        $f4  = "ZwQueryInformationProcess"      ascii wide
        $f5  = "IsDebugged"                     ascii wide
        $f6  = "NtGlobalFlags"                  ascii wide
        $f7  = "CheckRemoteDebuggerPresent"     ascii wide
        $f8  = "SetInformationThread"           ascii wide
        $f9  = "DebugActiveProcess"             ascii wide
        $f10 = "NtSetInformationThread"         ascii wide
        $f11 = "NtQueryInformationProcess"      ascii wide
        $f12 = "CloseHandle"                    ascii wide   // used in invalid-handle trick

        // --- Corroborating anti-analysis / unpacking indicators ---
        $s1  = "VirtualProtect"                 ascii wide
        $s2  = "LoadLibrary"                    ascii wide
        $s3  = "GetProcAddress"                 ascii wide
        $s4  = "kernel32"                       ascii wide nocase
        $s5  = "ntdll"                          ascii wide nocase

        // --- Timing / environment checks (indirect anti-debug) ---
        $t1  = "GetTickCount"                   ascii wide
        $t2  = "QueryPerformanceCounter"        ascii wide
        $t3  = "rdtsc"                          ascii wide nocase

    condition:
        // === Gate 1: must be a real PE ===
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and

        // === Gate 2: at least 2 distinct anti-debug API strings ===
        (2 of ($f*)) and

        // === Gate 3: structural corroboration — at least one of: ===
        (
            // (a) one of the anti-debug names is actually in the import table
            for any i in (0..pe.number_of_imports - 1) : (
                pe.imports[i] and
                (pe.import_details[0].name matches /(?i)(IsDebuggerPresent|CheckRemoteDebuggerPresent|OutputDebugString|NtQueryInformationProcess|ZwQueryInformationProcess|NtSetInformationThread|ZwQuerySystemInformation)/)
            )
        ) or (
            // (b) sample also shows dynamic-resolution / unpacking plumbing
            (2 of ($s*)) and (1 of ($t*))
        ) or (
            // (c) anti-debug strings sit in a writable+executable or high-entropy section
            //     (typical of packed / obfuscated loaders)
            for any sec in pe.sections : (
                (sec.characteristics & pe.SECTION_MEM_EXECUTE) != 0 and
                (sec.characteristics & pe.SECTION_MEM_WRITE)   != 0 and
                math.entropy(sec.raw_data_offset, sec.raw_data_size) >= 6.8 and
                (2 of ($f*)) in (sec.raw_data_offset .. sec.raw_data_offset + sec.raw_data_size)
            )
        ) and

        // === Gate 4: sanity — avoid tiny resource/DLL stubs and huge installers ===
        filesize < 20MB and
        pe.number_of_sections >= 2 and
        pe.number_of_sections <= 12
}
