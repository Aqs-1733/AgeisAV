// Project-authored static candidates. No script is executed.
// Metadata contains provenance, uncertainty and admission status.

rule Course_Script_BUG32_PolicySource : course report_candidate script
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "BUG32 script behavior hypothesis"
    strings:
        $g0_0 = /WScript\.Shell/ ascii wide nocase fullword
        $g1_0 = /RegWrite/ ascii wide nocase fullword
        $g2_0 = /C:\\bug32\\runner\.vbs/ ascii wide nocase fullword
        $g3_0 = /DisableTaskMgr/ ascii wide nocase fullword
        $g4_0 = /DisableRegistryTools/ ascii wide nocase fullword
    condition:
        filesize >= 4 and filesize <= 1MB and uint16(0) != 0x5A4D and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*)
}

rule Course_Script_BossDaMajor_Launcher : course report_candidate script
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "BossDaMajor script behavior hypothesis"
    strings:
        $g0_0 = /WScript\.Shell/ ascii wide nocase fullword
        $g1_0 = /C:\\Program\ Files\\mrsmajor\\Launcher\.vbs/ ascii wide nocase fullword
        $g2_0 = /creepysound\.mp3/ ascii wide nocase fullword
        $g3_0 = /DreS_X\.bat/ ascii wide nocase fullword
    condition:
        filesize >= 4 and filesize <= 1MB and uint16(0) != 0x5A4D and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule Course_Script_Yhzll_RunShell : course report_candidate script
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "yhzll batch behavior hypothesis"
    strings:
        $g0_0 = /@echo\ off/ ascii wide nocase fullword
        $g1_0 = /reg\ add/ ascii wide nocase fullword
        $g2_0 = /CurrentVersion\\Run/ ascii wide nocase fullword
        $g3_0 = /Syste2\.exe/ ascii wide nocase fullword
        $g4_0 = /taskkill/ ascii wide nocase fullword
        $g5_0 = /explorer\.exe/ ascii wide nocase fullword
    condition:
        filesize >= 4 and filesize <= 1MB and uint16(0) != 0x5A4D and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*) and
        1 of ($g5_*)
}

rule Course_Script_PowerShell_DownloadExec : course report_candidate script
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PowerShell network-evaluation heuristic"
    strings:
        $g0_0 = /System\.Net\.WebClient/ ascii wide nocase fullword
        $g0_1 = /Net\.WebClient/ ascii wide nocase fullword
        $g1_0 = /DownloadString/ ascii wide nocase fullword
        $g2_0 = /Invoke\-Expression/ ascii wide nocase fullword
        $g2_1 = /iex/ ascii wide nocase fullword
        $g3_0 = /https:\/\// ascii wide nocase
        $g3_1 = /http:\/\// ascii wide nocase
    condition:
        filesize >= 4 and filesize <= 1MB and uint16(0) != 0x5A4D and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule Course_Script_VBS_DownloadExec : course report_candidate script
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "VBScript network-write-run heuristic"
    strings:
        $g0_0 = /CreateObject/ ascii wide nocase fullword
        $g1_0 = /MSXML2\.XMLHTTP/ ascii wide nocase fullword
        $g1_1 = /Microsoft\.XMLHTTP/ ascii wide nocase fullword
        $g2_0 = /ADODB\.Stream/ ascii wide nocase fullword
        $g3_0 = /SaveToFile/ ascii wide nocase fullword
        $g4_0 = /WScript\.Shell/ ascii wide nocase fullword
        $g5_0 = /Run/ ascii wide nocase fullword
    condition:
        filesize >= 4 and filesize <= 1MB and uint16(0) != 0x5A4D and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*) and
        1 of ($g5_*)
}

rule Course_Script_JS_DownloadExec : course report_candidate script
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "JScript/HTA network-write-run heuristic"
    strings:
        $g0_0 = /ActiveXObject/ ascii wide nocase fullword
        $g1_0 = /MSXML2\.XMLHTTP/ ascii wide nocase fullword
        $g1_1 = /Microsoft\.XMLHTTP/ ascii wide nocase fullword
        $g2_0 = /ADODB\.Stream/ ascii wide nocase fullword
        $g3_0 = /SaveToFile/ ascii wide nocase fullword
        $g4_0 = /WScript\.Shell/ ascii wide nocase fullword
        $g5_0 = /Run/ ascii wide nocase fullword
    condition:
        filesize >= 4 and filesize <= 1MB and uint16(0) != 0x5A4D and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*) and
        1 of ($g5_*)
}
