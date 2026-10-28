rule suspicious_process_injection
{
    meta:
        description = "Detects unverified remote process injection and privilege manipulation patterns with atom-bound quality controls"
        author = "SecurE Antivirus"
        severity = "HIGH"
        date = "2026-10-13"

    strings:
        // High-cardinality, fullword API strings (avoids low-cardinality short atoms)
        $s1 = "RtlAdjustPrivilege" ascii wide fullword
        $s2 = "SeDebugPrivilege" ascii wide fullword
        $s3 = "CreateRemoteThread" ascii wide fullword
        $s4 = "WriteProcessMemory" ascii wide fullword
        $s5 = "VirtualAllocEx" ascii wide fullword
        $s6 = "NtUnmapViewOfSection" ascii wide fullword

        // False positive exclusions: Legitimate driver co-installers and setup packages
        $driver1 = "WdfCoInstaller" ascii wide nocase
        $driver2 = "winusbcoinstaller" ascii wide nocase
        $driver3 = "WUDFUpdate" ascii wide nocase
        $driver4 = "dpinst" ascii wide nocase

        // False positive exclusions: Developer environments and system diagnostics
        $admin1 = "Microsoft Visual Studio" ascii wide nocase
        $admin2 = "Sysinternals" ascii wide nocase
        $admin3 = "Process Explorer" ascii wide nocase
        $admin4 = "WinDbg" ascii wide nocase

    condition:
        // Short-circuit gate 1: Verify PE binary magic MZ header (0x5A4D)
        uint16(0) == 0x5A4D and

        // Short-circuit gate 2: Bound filesize to standard injector payloads (< 15MB)
        filesize < 15MB and

        // Short-circuit gate 3: Require high API coincidence threshold (at least 5 critical APIs)
        5 of ($s*) and

        // Short-circuit gate 4: Exclude known legitimate driver and developer components
        not any of ($driver*) and
        not any of ($admin*)
}
