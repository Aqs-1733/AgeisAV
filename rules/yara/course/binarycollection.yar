rule PMA_Feature_BookNetwork : course binarycollection
{
    strings:
        $s0 = "practicalmalwareanalysis.com"
        $s1 = "InternetOpenUrl"
        $s2 = "InternetReadFile"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_BookService : course binarycollection
{
    strings:
        $s0 = "practicalmalwareanalysis.com"
        $s1 = "DeleteService"
        $s2 = "CreatePipe"
        $s3 = "RegDeleteValue"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_BookShell : course binarycollection
{
    strings:
        $s0 = "practicalmalwareanalysis.com"
        $s1 = "CreatePipe"
        $s2 = "CreateProcess"
        $s3 = "cmd.exe"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_BookAutomation : course binarycollection
{
    strings:
        $s0 = "www.malwareanalysisbook.com/ad.html" wide
        $s1 = "CoCreateInstance"
        $s2 = "OleInitialize"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_BookConnection : course binarycollection
{
    strings:
        $s0 = "Error 1.1: No Internet"
        $s1 = "Success: Internet Connection"
        $s2 = "InternetGetConnectedState"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_ResourceProcess : course binarycollection
{
    strings:
        $s0 = "svchost.exe"
        $s1 = "LoadResource"
        $s2 = "WriteProcessMemory"
        $s3 = "SetThreadContext"
        $s4 = "GetThreadContext"
        $s5 = "ResumeThread"
        $s6 = "VirtualAllocEx"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_DriverResource : course binarycollection
{
    strings:
        $s0 = "Mlwx486.sys"
        $s1 = "CreateService"
        $s2 = "StartService"
        $s3 = "LoadResource"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_DriverService : course binarycollection
{
    strings:
        $s0 = "Lab10-0" ascii wide
        $s1 = ".sys" ascii wide
        $s2 = "CreateService"
        $s3 = "StartService"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_DriverModule : course binarycollection
{
    strings:
        $s0 = "Lab10-0" ascii wide
        $s1 = ".sys" ascii wide
        $s2 = "ntoskrnl.exe"
        $s3 = "KeTickCount"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_WinlogonResource : course binarycollection
{
    strings:
        $s0 = "GinaDLL" ascii wide nocase
        $s1 = "msgina32.dll" ascii wide nocase
        $s2 = "WlxLoggedOutSAS" ascii wide nocase
        $s3 = "LoadResource"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_MailClients : course binarycollection
{
    strings:
        $s0 = "Lab11-02.ini"
        $s1 = "MSIMN.EXE"
        $s2 = "OUTLOOK.EXE"
        $s3 = "THEBAT.EXE"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_KeyWindow : course binarycollection
{
    strings:
        $s0 = "kernel64x.dll" ascii wide nocase
        $s1 = "GetAsyncKeyState"
        $s2 = "GetForegroundWindow"
        $s3 = "CreateMutex"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_MappedService : course binarycollection
{
    strings:
        $s0 = "cisvc.exe"
        $s1 = "inet_epar32.dll"
        $s2 = "CreateFileMapping"
        $s3 = "CopyFile"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_DialogThread : course binarycollection
{
    strings:
        $s0 = "Practical Malware Analysis %d" ascii wide nocase
        $s1 = "Press OK to reboot" ascii wide nocase
        $s2 = "MessageBox"
        $s3 = "CreateThread"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_RemoteLibrary : course binarycollection
{
    strings:
        $s0 = "Lab12-01.dll"
        $s1 = "explorer.exe"
        $s2 = "CreateRemoteThread"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_HookLog : course binarycollection
{
    strings:
        $s0 = "practicalmalwareanalysis.log"
        $s1 = "SetWindowsHookEx"
        $s2 = "CallNextHookEx"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_RemoteUpdate : course binarycollection
{
    strings:
        $s0 = "winup.exe"
        $s1 = "URLDownloadToFile"
        $s2 = "CreateRemoteThread"
        $s3 = "AdjustTokenPrivileges"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_ResourceWeb : course binarycollection
{
    strings:
        $s0 = "ININET.dll" ascii wide nocase
        $s1 = "http://%s/%s/"
        $s2 = "InternetOpenUrl"
        $s3 = "LoadResource"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_SocketChild : course binarycollection
{
    strings:
        $s0 = "WSASocketA"
        $s1 = "CreateProcessA"
        $s2 = "GetModuleFileNameA"
        $s3 = "ws2_32.dll" ascii wide nocase
        $s4 = "SetHandleCount"
        $s5 = "GetLastActivePopup"
        $s6 = "GetEnvironmentStringsW"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and
        (uint16(uint32(0x3C) + 22) & 0x2000) == 0 and all of them
}

rule PMA_Feature_BitmapCapture : course binarycollection
{
    strings:
        $s0 = "GetDIBits"
        $s1 = "CreateCompatibleBitmap"
        $s2 = "BitBlt"
        $s3 = "GetDesktopWindow"
        $s4 = "GetTickCount"
        $s5 = "WriteFile"
        $s6 = "temp%08x"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_MysteryLoader : course binarycollection
{
    strings:
        $s0 = "DLL1.dll"
        $s1 = "DLL2.dll"
        $s2 = "DLL3.dll"
        $s3 = "malwareanalysisbook.com"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_MysteryLibrary : course binarycollection
{
    strings:
        $s0 = "mystery data %d"
        $s1 = "DLL" fullword
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}

rule PMA_Feature_ServiceLibrary : course binarycollection
{
    strings:
        $s0 = "_bd.dll"
        $s1 = "_ox.dll"
        $s2 = "CreateRemoteThread"
        $s3 = "WriteProcessMemory"
        $s4 = "CreateService"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 4) == 0x014C and all of them
}
