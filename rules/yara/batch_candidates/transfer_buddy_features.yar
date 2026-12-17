// The shared pe import is provided first by client_features.yar in this trial profile.
// The project/transport/log-artifact conjunction is required; download APIs alone are insufficient.
rule Archive_Feature_BuddyTransfer : feedback_candidate pe
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Buddy project artifacts with paired legacy user agents and file-transfer/process/registry interfaces"
    strings:
        $brand1 = "Buddy MFC Application" ascii wide nocase
        $brand2 = "Buddy.EXE" ascii wide nocase
        $brand3 = "Buddy Version " ascii wide nocase
        $ua1 = "Mozilla/4.2 (compatible)" ascii wide
        $ua2 = "Mozilla/4.3 (compatible)" ascii wide
        $temp = "%s\\%dres.tmp" ascii wide
        $flash = "\\Macromed\\Flash\\FlashInstall.log" ascii wide nocase
        $form = "Content-Type: application/x-www-form-urlencoded" ascii wide nocase
    condition:
        filesize >= 0x40 and filesize <= 16MB and pe.is_pe and
        2 of ($brand*) and all of ($ua*) and $temp and $flash and $form and
        pe.imports("WININET.dll", "HttpOpenRequestA") and pe.imports("WININET.dll", "InternetReadFile") and
        pe.imports("KERNEL32.dll", "WriteFile") and pe.imports("KERNEL32.dll", "CreateProcessA") and
        pe.imports("KERNEL32.dll", "CreateMutexA") and pe.imports("ADVAPI32.dll", "RegSetValueExA")
}
