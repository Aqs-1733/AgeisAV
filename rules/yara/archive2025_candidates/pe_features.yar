import "pe"

// Experimental static feature recognition. Imported APIs are not observed calls.
// No family attribution or automatic malware verdict follows from these matches.
rule Archive_Feature_ObfuscatedServiceDropper : archive2025_candidate pe
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Reversed API-name fragments with file staging and service interfaces"
    strings:
        $obfuscated1 = "FaNretupmoCteGmeW" ascii
        $obfuscated2 = "TlacoLteGime" ascii
        $obfuscated3 = "WetucexEllehS" ascii
    condition:
        filesize >= 0x200 and filesize <= 48MB and pe.is_pe and
        2 of ($obfuscated*) and
        pe.imports("KERNEL32.dll", "GetTempFileNameW") and
        pe.imports("KERNEL32.dll", "WriteFile") and
        pe.imports("KERNEL32.dll", "CreateProcessW") and
        pe.imports("ADVAPI32.dll", "OpenSCManagerW") and
        pe.imports("ADVAPI32.dll", "CreateServiceW") and
        pe.imports("SHELL32.dll", "ShellExecuteW")
}

rule Archive_Feature_LoaderRepacker : archive2025_candidate pe
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "LoaderRepacker project with token and process manipulation interfaces"
    strings:
        $project = "\\LoaderRepacker\\" ascii wide nocase
        $debug = "\\Release\\LoaderRepacker.pdb" ascii wide nocase
    condition:
        filesize >= 0x200 and filesize <= 48MB and pe.is_pe and
        pe.machine == pe.MACHINE_AMD64 and all of them and
        pe.imports("KERNEL32.dll", "OpenProcess") and
        pe.imports("KERNEL32.dll", "ResumeThread") and
        pe.imports("KERNEL32.dll", "VirtualAlloc") and
        pe.imports("ADVAPI32.dll", "DuplicateTokenEx") and
        pe.imports("ADVAPI32.dll", "SetThreadToken") and
        pe.imports("ADVAPI32.dll", "CreateProcessAsUserW") and
        pe.imports("WTSAPI32.dll", "WTSEnumerateProcessesW")
}

rule Archive_Feature_VuwPackedPE : archive2025_candidate pe
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed Vuw debug artifact and unusual firmware, pipe and bitmap import constellation"
    strings:
        $debug = "\\vuw.pdb" ascii wide nocase
    condition:
        filesize >= 0x200 and filesize <= 48MB and pe.is_pe and
        pe.machine == pe.MACHINE_I386 and $debug and
        pe.imports("KERNEL32.dll", "SetFirmwareEnvironmentVariableA") and
        pe.imports("KERNEL32.dll", "CreateNamedPipeA") and
        pe.imports("KERNEL32.dll", "GetNamedPipeHandleStateA") and
        pe.imports("GDI32.dll", "GetBitmapBits") and
        pe.imports("USER32.dll", "GetMessageTime")
}
