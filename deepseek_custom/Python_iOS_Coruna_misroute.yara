rule Python_iOS_Coruna_Misroute_Cleanup_Script
{
    meta:
        description = "Detects the specific Python script used to clean up iOS 18+ Coruna misrouting in the device management backend"
        author = "Your Name"
        date = "2026-12-14"
        reference = "User-provided script analysis"
        severity = "informational"

    strings:
        // 1. Unique file header and usage instructions (Chinese + English mixed)
        $header1 = "iOS 18+ 误走 Coruna 被标 Coruna-PLNet 受控" ascii wide
        $header2 = "demote_ios18_coruna_misroute" ascii wide
        $header3 = "取消 is_controlled" ascii wide

        // 2. Specific database field names (rare combinations)
        $field1 = "jbsdk_version" ascii wide
        $field2 = "platform_version" ascii wide
        $field3 = "is_controlled" ascii wide

        // 3. Specific regular expression for iOS version extraction
        $regex1 = "(?:iPhone|iPad|iPod).*?OS (\\d+)[_.]" ascii wide

        // 4. Specific SQLAlchemy query fragment
        $query1 = "Device.is_controlled.is_(True)" ascii wide
        $query2 = "Device.jbsdk_version.like" ascii wide
        $query3 = "%Coruna%" ascii wide

        // 5. Specific output strings
        $output1 = "已清理 iOS18+ Coruna 误标受控" ascii wide
        $output2 = "iOS18+ Coruna 误标受控" ascii wide

    condition:
        uint16(0) != 0x5A4D and // Exclude PE files (this is a script)
        filesize < 100KB and
        // Core logic: Must contain specific header/usage instructions AND multiple unique database/query fragments
        (
            any of ($header*) or
            all of ($field*) or
            (any of ($query*) and $regex1)
        ) and
        // Strengthen: Must also contain at least one output string to reduce false positives from generic database scripts
        any of ($output*)
}
