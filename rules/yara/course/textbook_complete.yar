import "pe"

// Complete supplied textbook scope. Packer signatures recognize observed instances only.

rule PMA_Feature_Lab10_DriverLoader : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "C:\\Windows\\System32\\Lab10-01.sys" ascii wide nocase fullword
        $g1_0 = "CreateServiceA" ascii wide nocase fullword
        $g2_0 = "StartServiceA" ascii wide nocase fullword
        $g3_0 = "ControlService" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule PMA_Feature_Lab10_ProcessLoader : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "\\\\.\\ProcHelper" ascii wide nocase
        $g1_0 = "Process Helper" ascii wide nocase fullword
        $g2_0 = "http://www.malwareanalysisbook.com/ad.html" ascii wide nocase fullword
        $g3_0 = "CreateServiceA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule PMA_Feature_Lab11_KeylogDll : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "C:\\WINDOWS\\System32\\kernel64x.dll" ascii wide nocase fullword
        $g1_0 = "zzz69806582" ascii wide nocase fullword
        $g2_0 = "GetAsyncKeyState" ascii wide nocase fullword
        $g3_0 = "GetWindowTextA" ascii wide nocase fullword
        $g4_0 = "<SHIFT>" ascii wide nocase
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*)
}

rule PMA_Artifact_Lab12_MessageDll : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Practical Malware Analysis %d" ascii wide nocase fullword
        $g1_0 = "Press OK to reboot" ascii wide nocase fullword
        $g2_0 = "MessageBoxA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule PMA_Feature_Lab12_RemoteInjector : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Lab12-01.dll" ascii wide nocase fullword
        $g1_0 = "explorer.exe" ascii wide nocase fullword
        $g2_0 = "WriteProcessMemory" ascii wide nocase fullword
        $g3_0 = "EnumProcessModules" ascii wide nocase fullword
        $g4_0 = "OpenProcess" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*)
}

rule PMA_Feature_Hollowing_EncodedFixture : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Shared observed hollowing APIs plus a specific encoded payload marker; static sample scope"
    strings:
        $g0_0 = "\\svchost.exe" ascii wide nocase
        $g1_0 = "GetThreadContext" ascii wide nocase fullword
        $g2_0 = "SetThreadContext" ascii wide nocase fullword
        $g3_0 = "WriteProcessMemory" ascii wide nocase fullword
        $g4_0 = "VirtualAllocEx" ascii wide nocase fullword
        $g5_0 = "JAAAAAAA\\AA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*) and
        1 of ($g5_*)
}

rule PMA_Feature_Lab13_XorConfig : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed XOR-obfuscated domain marker with callback template and APIs; no payload execution"
    strings:
        $g0_0 = "KIZXORXZWVZWLZI^ZUZWBHRH" ascii wide nocase fullword
        $g1_0 = "http://%s/%s/" ascii wide nocase
        $g2_0 = "InternetOpenUrlA" ascii wide nocase fullword

    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        pe.imports("WS2_32.dll", 57)
}

rule PMA_Fingerprint_Lab13_BitmapCipher : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "temp%08x" ascii wide nocase fullword
        $g1_0 = "BitBlt" ascii wide nocase fullword
        $g2_0 = "GetDIBits" ascii wide nocase fullword
        $g3_0 = "CreateCompatibleBitmap" ascii wide nocase fullword
        $code0 = { 00 8b 4d b4 51 ff 15 08 60 40 00 8d 55 94 52 6a 18 8b 45 e8 50 ff 15 0c }
        $code1 = { f0 78 40 00 c1 e1 08 03 ca 89 0d ec 78 40 00 c1 e8 10 a3 e8 78 40 00 6a }
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        $code0 and
        $code1
}

rule PMA_Feature_Lab13_RemoteShell : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "www.practicalmalwareanalysis.com" ascii wide nocase fullword
        $g1_0 = "ERROR: API    = %s." ascii wide nocase
        $g2_0 = "   error code = %d." ascii wide nocase
        $g3_0 = "CreatePipe" ascii wide nocase fullword
        $g4_0 = "WSASocketA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*)
}

rule PMA_Artifact_Lab15_BranchPuzzle : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Son, I am disappoint." ascii wide nocase
        $g1_0 = "Good Job!" ascii wide nocase
        $g2_0 = "printf" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule PMA_Feature_Lab15_BambooBranch : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Bamboo::" ascii wide nocase
        $g1_0 = "not enough name" ascii wide nocase fullword
        $g2_0 = "internet unable" ascii wide nocase fullword
        $g3_0 = "InternetReadFile" ascii wide nocase fullword
        $g4_0 = "ShellExecuteA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*)
}

rule PMA_Artifact_Lab15_ProcessViewer : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Process Viewer v1.3" ascii wide nocase fullword
        $g1_0 = "PROCESS NAME:  %s" ascii wide nocase fullword
        $g2_0 = "CreateToolhelp32Snapshot (of processes)" ascii wide nocase
        $g3_0 = "Process32First" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule PMA_Artifact_Lab16_TlsPuzzle : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "You entered the correct password!" ascii wide nocase
        $g1_0 = "usage: %s <4 character password>" ascii wide nocase
        $g2_0 = "Incorrect password, Try again." ascii wide nocase
        $g3_0 = "OutputDebugStringA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule PMA_Fingerprint_Lab16_TimingClient : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "QueryPerformanceCounter" ascii wide nocase fullword
        $g1_0 = "WSASocketA" ascii wide nocase fullword
        $g2_0 = "cmd.exe" ascii wide nocase fullword
        $code0 = { 68 04 01 00 00 8d 8d f8 fd ff ff 51 8d 95 f8 fd ff ff 52 ff 15 08 50 40 }
        $code1 = { 14 85 40 00 c1 e1 08 03 ca 89 0d 10 85 40 00 c1 e8 10 a3 0c 85 40 00 6a }
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        $code0 and
        $code1
}

rule PMA_Feature_RDO_ConfigAgent : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Encrypt Magic Number For This Remote Shell Session [0x%02x]" ascii wide nocase
        $g1_0 = "Services '%s' Have Been Infected! Install Failed!" ascii wide nocase
        $g2_0 = "CWaveIn::PerPareBuffer: waveInPrepareHeader error." ascii wide nocase
        $g3_0 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule PMA_Fingerprint_Lab01_UPXFixture : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Two observed packed-image byte anchors; identifies this teaching instance, not the packer as malware"
    strings:
        $code0 = { ef dd 77 ff 83 ec 10 8d 44 24 00 c7 03 10 30 40 00 50 08 08 40 10 40 10 }
        $code1 = { 11 db 73 e4 31 c9 83 e8 03 72 0d c1 e0 08 8a 06 46 83 f0 ff 74 74 89 c5 }
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        $code0 and
        $code1
}

rule PMA_Fingerprint_Lab18_UPXFixture : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Two observed packed-image byte anchors; identifies this teaching instance, not the packer as malware"
    strings:
        $code0 = { db ff ff ff 55 8b ec 83 ec 08 8b 45 08 33 c9 8a 08 c1 f9 02 8b 55 0c 8a }
        $code1 = { 11 db 73 e4 31 c9 83 e8 03 72 0d c1 e0 08 8a 06 46 83 f0 ff 74 74 89 c5 }
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        $code0 and
        $code1
}

rule PMA_Fingerprint_Lab18_PECFixture : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Two observed packed-image byte anchors; identifies this teaching instance, not the packer as malware"
    strings:
        $code0 = { 11 57 20 78 44 58 33 81 59 12 65 04 5a 48 64 11 5b 20 63 45 5c c2 04 60 }
        $code1 = { 85 de 90 40 00 01 85 e2 90 40 00 bb 7b 11 00 00 03 9d ea 90 40 00 03 9d }
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        $code0 and
        $code1
}

rule PMA_Fingerprint_Lab18_ASPFixture : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Two observed packed-image byte anchors; identifies this teaching instance, not the packer as malware"
    strings:
        $code0 = { 30 57 c7 3e cc 90 37 44 80 03 47 11 b5 1d 7e 26 d9 87 90 03 02 48 cf e8 }
        $code1 = { 00 89 85 26 04 00 00 8b f8 8d 5d 5e 53 50 ff 95 49 0f 00 00 89 85 4d 05 }
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        $code0 and
        $code1
}

rule PMA_Fingerprint_Lab18_NonstandardFixture : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Two observed packed-image byte anchors; identifies this teaching instance, not the packer as malware"
    strings:
        $code0 = { e2 fa 5d 03 ea 45 59 89 6b 08 56 8b f7 2b f5 f3 a4 ac 5e b1 80 aa 3b 7e }
        $code1 = { 03 fd 50 d3 4e 91 75 28 d7 bc 12 d7 9a 6a 0a b9 36 32 db b8 5c f8 49 23 }
    condition:
        filesize >= 64 and filesize <= 16MB and uint16(0) == 0x5A4D and
        $code0 and
        $code1
}

rule PMA_Feature_Lab19_InjectorDiagnostics : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Error injecting process" ascii wide nocase fullword
        $g1_0 = "CreateRemoteThread error: %08x" ascii wide nocase fullword
        $g2_0 = "WriteProcessMemory error: %08x" ascii wide nocase fullword
        $g3_0 = "\\http\\shell\\open\\command" ascii wide nocase
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule PMA_Artifact_Lab19_ShellcodeLauncher : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Creating shellcode buffer failed. Exiting" ascii wide nocase fullword
        $g1_0 = "Couldn't open shellcode-containing file %s: %08x" ascii wide nocase fullword
        $g2_0 = "ERROR: bad args to fillPreambleBuffer" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule PMA_Feature_Lab20_CppDownloader : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "http://www.practicalmalwareanalysis.com/cpp.html" ascii wide nocase fullword
        $g1_0 = "empdownload.exe" ascii wide nocase fullword
        $g2_0 = "URLDownloadToFileA" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule PMA_Feature_Lab20_FtpCollector : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "ftp.practicalmalwarenalaysis.com" ascii wide nocase fullword
        $g1_0 = "Home ftp client" ascii wide nocase fullword
        $g2_0 = "FtpPutFileA" ascii wide nocase fullword
        $g3_0 = "FtpSetCurrentDirectoryA" ascii wide nocase fullword
        $g4_0 = "%s-%d.doc" ascii wide nocase
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*)
}

rule PMA_Feature_Lab20_HttpClient : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = ".?AUBackdoorClientParentError@@" ascii wide nocase
        $g1_0 = "Error conducting machine survey" ascii wide nocase fullword
        $g2_0 = "Beacon response Error" ascii wide nocase fullword
        $g3_0 = "Error uploading file" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule PMA_Fingerprint_Lab21_MixedClient : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "WSASocketA" ascii wide nocase fullword
        $g1_0 = "mscoree.dll" ascii wide nocase fullword
        $code0 = { 00 00 41 b8 0d 01 00 00 48 89 85 08 01 00 00 48 8b 05 b2 79 00 00 c7 85 }
        $code1 = { 60 48 8b 4c 24 58 e8 e9 48 00 00 48 89 44 24 50 48 83 7c 24 50 00 74 41 }
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        $code0 and
        $code1
}

rule PMA_Feature_Lab21_Wow64Injector : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "C:\\Windows\\SysWOW64\\" ascii wide nocase
        $g1_0 = "Lab21-02x.dll" ascii wide nocase fullword
        $g2_0 = "EnumProcessModulesEx" ascii wide nocase fullword
        $g3_0 = "WriteProcessMemory" ascii wide nocase fullword
        $g4_0 = "IsWow64Process" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*)
}

rule PMA_Artifact_Lab06_Connectivity : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "Success: Internet Connection" ascii wide nocase fullword
        $g1_0 = "Error 1.1: No Internet" ascii wide nocase fullword
        $g2_0 = "InternetGetConnectedState" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule PMA_Artifact_Lab09_HelperChain : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "DLL1Print" ascii wide nocase fullword
        $g0_1 = "DLL2Print" ascii wide nocase fullword
        $g0_2 = "DLL3Print" ascii wide nocase fullword
        $g1_0 = "DLL 1 mystery data %d" ascii wide nocase fullword
        $g1_1 = "DLL 2 mystery data %d" ascii wide nocase fullword
        $g1_2 = "DLL 3 mystery data %d" ascii wide nocase fullword
        $g2_0 = "GetCurrentProcess" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule PMA_Fingerprint_Lab09_EncodedClient : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "WSASocketA" ascii wide nocase fullword

        $code0 = { bd fc fe ff ff 8b 45 08 0f be 14 10 33 ca 8b 85 f8 fe ff ff 88 8c 05 00 }
        $code1 = { d0 52 40 00 c1 e1 08 03 ca 89 0d cc 52 40 00 c1 e8 10 a3 c8 52 40 00 6a }
    condition:
        filesize >= 0x40 and filesize <= 16MB and uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and uint32(0x3C) <= filesize-24 and uint32(uint32(0x3C)) == 0x00004550 and
        1 of ($g0_*) and
        pe.imports("WS2_32.dll", 52) and
        $code0 and
        $code1
}

rule PMA_Artifact_Lab11_Config : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "CHMMXaL@MV@SD@O@MXRHRCNNJ" ascii wide nocase
    condition:
        filesize >= 4 and filesize <= 64KB and uint16(0) != 0x5A4D and uint32(0) != 0x46445025 and
        1 of ($g0_*)
}

rule PMA_Artifact_IDA_AntiVmHelper : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "from idautils import *" ascii wide nocase
        $g1_0 = "GetMnem" ascii wide nocase fullword
        $g2_0 = "Number of potential Anti-VM instructions" ascii wide nocase fullword
        $g3_0 = "SetColor" ascii wide nocase fullword
    condition:
        filesize >= 4 and filesize <= 64KB and uint16(0) != 0x5A4D and uint32(0) != 0x46445025 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule PMA_Fingerprint_Lab19_EncodedShellcode : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "GOGBGMHJHDGJHDCOGDGPGNCPHDGIGFGMGMGDGPGEGFCPGBGOGOGPHJFPHFHDGFHCCOGFHIGFAA" ascii wide nocase
        $code0 = { 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 }
        $code1 = { 45 41 46 48 49 41 42 4f 4b 49 4c 45 4b 42 49 49 4c 46 4b 43 41 41 42 4f }
    condition:
        filesize >= 4 and filesize <= 64KB and uint16(0) != 0x5A4D and uint32(0) != 0x46445025 and
        1 of ($g0_*) and
        $code0 and
        $code1
}

rule PMA_Feature_Lab19_PrintfPdf : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed PDF JavaScript format-string and heap-spray constellation; no JavaScript evaluation"
    strings:
        $g0_0 = "/JavaScript" ascii wide nocase
        $g1_0 = "util.printf" ascii wide nocase fullword
        $g2_0 = "%45000f" ascii wide nocase
        $g3_0 = "unescape" ascii wide nocase fullword
        $g4_0 = "heapblock" ascii wide nocase fullword
        $g5_0 = "%u0A0A%u0A0A" ascii wide nocase
    condition:
        filesize >= 8 and filesize <= 2MB and uint32(0) == 0x46445025 and uint8(4) == 0x2D and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*) and
        1 of ($g4_*) and
        1 of ($g5_*)
}

rule PMA_Fingerprint_Lab19_RawShellcode : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $code0 = { 89 e5 81 ec 7c 01 00 00 e8 6e 01 00 00 8e 4e 0e ec 72 fe b3 16 83 b9 b5 }
        $code1 = { 5b 4f 03 c7 bf a5 17 00 7c ad 9b 7d df ac 08 da 76 16 65 fa 10 1f 79 0a }
    condition:
        filesize >= 4 and filesize <= 64KB and uint16(0) != 0x5A4D and uint32(0) != 0x46445025 and
        $code0 and
        $code1
}

rule PMA_Artifact_Lab20_Config : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $code0 = { 0d 0c 0f 08 7f 7c 79 60 7e 60 7e 60 7f 4e 12 4e 0d 4e 1e 4e 1e 4e 11 4e }
        $code1 = { 01 4e 3a 4e 36 2f 7b 4e 3c 4e 60 4e 2b 4e 36 4e 2b 4e 4e 4e 36 4f 7b 4e }
    condition:
        filesize >= 4 and filesize <= 64KB and uint16(0) != 0x5A4D and uint32(0) != 0x46445025 and
        $code0 and
        $code1
}

rule PMA_Artifact_IDA_DecodeHelper : course textbook_complete
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed textbook static feature combination"
    strings:
        $g0_0 = "sea = ScreenEA()" ascii wide nocase
        $g1_0 = "decoded_byte = b ^ 0x55" ascii wide nocase fullword
        $g2_0 = "PatchByte(sea+i,decoded_byte)" ascii wide nocase
        $g3_0 = "for i in range(0x00,0x50)" ascii wide nocase
    condition:
        filesize >= 4 and filesize <= 64KB and uint16(0) != 0x5A4D and uint32(0) != 0x46445025 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}
