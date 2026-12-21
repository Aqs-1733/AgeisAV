// User's Sigma report, PDF pp. 6,35-37. Strings are inert detection data.
// Candidate requires the project title, author link, command cluster and registry API.
rule Course_Feature_Extra2_Hrtg : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived HRTG project and destructive-command feature conjunction"
    strings:
        $title_utf8 = { E9 BB 91 E4 BA BA E6 8A AC E6 A3 BA E7 97 85 E6 AF 92 }
        $title_utf16 = { D1 9E BA 4E AC 62 FA 68 C5 75 D2 6B }
        $title_gbk = { BA DA C8 CB CC A7 B9 D7 B2 A1 B6 BE }
        $author_link = "www.ixigua.com/home/52180253312" ascii wide nocase
        $takeown = "takeown /f" ascii wide nocase
        $system_directory = "%windir%\\system32" ascii wide nocase
        $acl_tool = "cacls" ascii wide nocase fullword
        $grant_marker = "%username%:F" ascii wide nocase
        $delete_flags = "del /s /q /f" ascii wide nocase
        $registry_api = "RegSetValueExA" ascii fullword
    condition:
        filesize >= 0x40 and filesize <= 48MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($title_*) and $author_link and $takeown and $system_directory and
        $acl_tool and $grant_marker and $delete_flags and $registry_api
}
