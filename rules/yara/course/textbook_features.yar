// Project-authored textbook feature combinations; static evidence only.

rule PMA_Feature_Lab06_CommandPage : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab06: command-page configuration and diagnostic constellation"
    strings:
        $f0 = "http://www.practicalmalwareanalysis.com/cc.htm" ascii wide nocase fullword
        $f1 = "Success: Parsed command is %c" ascii wide nocase fullword
        $agent0 = "Internet Explorer 7.5/pma" ascii wide nocase fullword
        $agent1 = "Internet Explorer 7.50/pma%d" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and $f0 and $f1 and 1 of ($agent*)
}

rule PMA_Feature_Lab09_XPSService : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab09/16: XPS service configuration; trailing and embedded spaces are significant"
    strings:
        $f0 = "http://www.practicalmalwareanalysis.com" ascii wide nocase fullword
        $f1 = "SOFTWARE\\Microsoft \\XPS" ascii wide nocase fullword
        $f2 = "%SYSTEMROOT%\\system32\\" ascii wide nocase
        $f3 = "CreateServiceA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab09_DllJob : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab09: linked teaching DLL exports and scheduled-job API"
    strings:
        $f0 = "malwareanalysisbook.com" ascii wide nocase fullword
        $f1 = "DLL1Print" ascii wide nocase fullword
        $f2 = "DLL2Print" ascii wide nocase fullword
        $f3 = "DLL3GetStructure" ascii wide nocase fullword
        $f4 = "NetScheduleJobAdd" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab10_FirewallDriver : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab10: teaching firewall-policy writer; API strings alone are insufficient"
    strings:
        $f0 = "\\Registry\\Machine\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall" ascii wide nocase
        $f1 = "EnableFirewall" ascii wide nocase fullword
        $f2 = "RtlWriteRegistryValue" ascii wide nocase fullword
        $f3 = "RtlCreateRegistryKey" ascii wide nocase fullword
        $f4 = "Important System Driver" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab10_DriverDropper : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab10: embedded driver and service-loader constellation"
    strings:
        $f0 = "C:\\Windows\\System32\\Mlwx486.sys" ascii wide nocase fullword
        $f1 = "KeServiceDescriptorTable" ascii wide nocase fullword
        $f2 = "CreateServiceA" ascii wide nocase fullword
        $f3 = "StartServiceA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab10_ProcessHelper : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab10: paired device names and process-helper teaching driver markers"
    strings:
        $f0 = "\\DosDevices\\ProcHelper" ascii wide nocase
        $f1 = "\\Device\\ProcHelper" ascii wide nocase
        $f2 = "IoGetCurrentProcess" ascii wide nocase fullword
        $f3 = "IoCreateSymbolicLink" ascii wide nocase fullword
        $f4 = "Important Process Helper" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab11_GinaInstall : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab11: GINA payload/configuration; not a generic GINA-malware verdict"
    strings:
        $f0 = "msgina32.dll" ascii wide nocase fullword
        $f1 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" ascii wide nocase fullword
        $f2 = "msutil32.sys" ascii wide nocase fullword
        $f3 = "WlxActivateUserShell" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab11_AppInitMail : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab11: AppInit payload plus mail-client/protocol markers"
    strings:
        $f0 = "AppInit_DLLs" ascii wide nocase fullword
        $f1 = "spoolvxx32.dll" ascii wide nocase fullword
        $f2 = "OUTLOOK.EXE" ascii wide nocase fullword
        $f3 = "THEBAT.EXE" ascii wide nocase fullword
        $f4 = "RCPT TO:" ascii wide nocase
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab11_CisvcPatch : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab11: specific DLL/service strings and mapped-file APIs"
    strings:
        $f0 = "C:\\WINDOWS\\System32\\inet_epar32.dll" ascii wide nocase fullword
        $f1 = "net start cisvc" ascii wide nocase fullword
        $f2 = "CreateFileMappingA" ascii wide nocase fullword
        $f3 = "MapViewOfFile" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab12_Keylogger : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab12: named keylog artifact with special-key and hook markers"
    strings:
        $f0 = "practicalmalwareanalysis.log" ascii wide nocase fullword
        $f1 = "[BACKSPACE]" ascii wide nocase
        $f2 = "[CAPS LOCK]" ascii wide nocase
        $f3 = "SetWindowsHookExA" ascii wide nocase fullword
        $f4 = "CallNextHookEx" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab12_Updater : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab12: updater path constellation with injection API; static presence only"
    strings:
        $f0 = "http://www.practicalmalwareanalysis.com/updater.exe" ascii wide nocase fullword
        $f1 = "\\system32\\wupdmgrd.exe" ascii wide nocase
        $f2 = "\\system32\\wupdmgr.exe" ascii wide nocase
        $f3 = "winlogon.exe" ascii wide nocase fullword
        $f4 = "CreateRemoteThread" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab14_PngDownloader : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab14: formatted PNG callback plus profile/user and cache-download APIs"
    strings:
        $f0 = "http://www.practicalmalwareanalysis.com/%s/%c.png" ascii wide nocase fullword
        $f1 = "URLDownloadToCacheFileA" ascii wide nocase fullword
        $f2 = "GetCurrentHwProfileA" ascii wide nocase fullword
        $f3 = "GetUserNameA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab14_TenfourPipe : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab14: teaching URL, custom alphabet and named-pipe marker"
    strings:
        $f0 = "http://127.0.0.1/tenfour.html" ascii wide nocase fullword
        $f1 = "Internet Surf" ascii wide nocase fullword
        $f2 = "DisconnectNamedPipe" ascii wide nocase fullword
        $f3 = "WXYZlabcd3fghijko12e456789ABCDEFGHIJKL+/MNOPQRSTUVmn0pqrstuvwxyz" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}

rule PMA_Feature_Lab14_Autobat : course textbook sample_feature
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Lab14: start-page/payload/HTTP header constellation"
    strings:
        $f0 = "http://www.practicalmalwareanalysis.com/start.htm" ascii wide nocase fullword
        $f1 = "C:\\autobat.exe" ascii wide nocase fullword
        $f2 = "Accept-Encoding: gzip, deflate" ascii wide nocase fullword
        $f3 = "CreateProcessA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and
        uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize - 24 and
        uint32(uint32(0x3C)) == 0x00004550 and all of them
}
