rule Suspicious_Ransomware_Shadow_Copy_Deletion
{
    meta:
        description = "Detects scripts or artifacts containing commands used to delete Volume Shadow Copies or disable Windows recovery"
        author = "dtinarta-sec"
        date = "2026-12-27"
        reference = "https://attack.mitre.org/techniques/T1490/"
        mitre_attack = "T1490"
        severity = "critical"

    strings:
        $vss1 = "vssadmin" ascii wide nocase
        $vss2 = "delete shadows" ascii wide nocase
        $wmic = "shadowcopy delete" ascii wide nocase
        $bcd1 = "bcdedit" ascii wide nocase
        $bcd2 = "recoveryenabled no" ascii wide nocase
        $wbadmin = "wbadmin delete catalog" ascii wide nocase

    condition:
        filesize < 5MB and (
            ($vss1 and $vss2) or
            $wmic or
            ($bcd1 and $bcd2) or
            $wbadmin
        )
}
