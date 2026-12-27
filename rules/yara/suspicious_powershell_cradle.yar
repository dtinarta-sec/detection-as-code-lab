rule Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "Detects PowerShell scripts combining web download methods with in-memory execution or Base64 decoding"
        author = "dtinarta-sec"
        date = "2026-12-27"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
        mitre_attack = "T1059.001"
        severity = "high"

    strings:
        $dl1 = "Net.WebClient" ascii wide nocase
        $dl2 = "DownloadString" ascii wide nocase
        $dl3 = "DownloadData" ascii wide nocase
        $dl4 = "Invoke-WebRequest" ascii wide nocase

        $exec1 = "Invoke-Expression" ascii wide nocase
        $exec2 = "IEX(" ascii wide nocase
        $exec3 = "IEX " ascii wide nocase
        $exec4 = "FromBase64String" ascii wide nocase
        $exec5 = "-EncodedCommand" ascii wide nocase

    condition:
        filesize < 1MB and (any of ($dl*)) and (any of ($exec*))
}
