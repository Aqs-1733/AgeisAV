// The scoped batch profile imports pe in client_features.yar.

// Trial static recognition: no claim that launcher paths or packing alone are malicious.
rule Archive_Feature_DualSectionLauncher : feedback_candidate pe
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed dual-section layout with paired launcher artifacts and device/network interfaces"
    strings:
        $game = "\\NEOWIZ\\PMang\\common\\PMLauncher.exe" ascii wide nocase
        $security = "\\Program Files\\ESTsoft\\ALYac\\AYLaunch.exe" ascii wide nocase
    condition:
        filesize >= 0x40 and filesize <= 16MB and pe.is_pe and
        pe.number_of_sections == 2 and pe.sections[0].name == pe.sections[1].name and
        $game and $security and
        pe.imports("KERNEL32.dll", "DeviceIoControl") and
        pe.imports("WS2_32.dll", "connect") and pe.imports("WS2_32.dll", "send") and
        pe.imports("IPHLPAPI.dll", "GetAdaptersAddresses")
}
