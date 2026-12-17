// Previously staged course-report combinations; now checked against the supplied originals.

rule PMA_Feature_Lab03_01 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "CONNECT %s:%i HTTP/1.0" ascii wide nocase fullword
        $s2 = "VideoDriver" ascii wide nocase fullword
        $s3 = "vmx32to64.exe" ascii wide nocase fullword
        $s4 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab03_02 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "Install" ascii wide nocase fullword
        $s2 = "ServiceMain" ascii wide nocase fullword
        $s3 = "UninstallService" ascii wide nocase fullword
        $s4 = "installA" ascii wide nocase fullword
        $s5 = "uninstallA" ascii wide nocase fullword
        $s6 = "IPRIP" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab07_01 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "Malservice" ascii wide nocase fullword
        $s2 = "HGL345" ascii wide nocase fullword
        $s3 = "CreateServiceA" ascii wide nocase fullword
        $s4 = "InternetOpenUrlA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab07_02 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "http://www.malwareanalysisbook.com/ad.html" ascii wide nocase fullword
        $s2 = "CoCreateInstance" ascii wide nocase fullword
        $s3 = "SysAllocString" ascii wide nocase fullword
        $s4 = "OleInitialize" ascii wide nocase fullword
        $ole_module = "OLEAUT32.dll" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        ($s1 and $s2 and $s4 and ($s3 or $ole_module))
}

rule PMA_Feature_Lab07_03_DLL : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "SADFHUHF" ascii wide nocase fullword
        $s2 = "127.26.152.13" ascii wide nocase fullword
        $s3 = "CreateProcessA" ascii wide nocase fullword
        $s4 = "CreateMutexA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab07_03_EXE : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii wide nocase fullword
        $s2 = "kerne132.dll" ascii wide nocase fullword
        $s3 = "CreateFileMappingA" ascii wide nocase fullword
        $s4 = "MapViewOfFile" ascii wide nocase fullword
        $s5 = "CopyFileA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

