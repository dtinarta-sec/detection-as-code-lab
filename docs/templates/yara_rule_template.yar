rule Template_Suspicious_Artifact
{
    meta:
        description = "Short description of the malware family or malicious artifact pattern"
        author = "dtinarta-sec"
        date = "2026-12-27"
        reference = "https://attack.mitre.org/techniques/T1027/"
        mitre_attack = "T1027"
        severity = "medium"

    strings:
        $str1 = "example_unique_indicator" ascii wide nocase
        $hex1 = { 4D 5A 90 00 }

    condition:
        $hex1 at 0 and $str1 and filesize < 5MB
}
