// pe is imported by client_features.yar in this explicitly scoped trial profile.
// Recognizes a coherent observed agent feature set, not gaming or screenshot APIs alone.
rule Archive_Feature_PokerDnsScreen : feedback_candidate pe
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Poker-targeting artifacts with DNS commands, framed transport and screen-capture interfaces"
    strings:
        $game1 = "GRANDGAMEH\\Poker" ascii wide
        $game2 = "GRANDGAME\\Poker" ascii wide
        $game3 = "MINTGAMEH\\Poker" ascii wide
        $game4 = "MINTGAME\\Poker" ascii wide
        $game5 = "SWEETGAME\\Poker" ascii wide
        $dns = "interface ip set dns \"%s\" static %s primary" ascii wide
        $flush = "/flushdns" ascii wide
        $ipconfig = "ipconfig" ascii wide
        $proxy = "proxy.exe" ascii wide
        $proto1 = "VIEW:%6ld%d" ascii wide
        $proto2 = "UIP1:%6ld%d" ascii wide
        $proto3 = "IPD1:%6ld%d" ascii wide
        $proto4 = "PORT:%6ld%d" ascii wide
    condition:
        filesize >= 0x40 and filesize <= 16MB and pe.is_pe and
        3 of ($game*) and 3 of ($proto*) and $dns and $flush and $ipconfig and $proxy and
        pe.imports("GDI32.dll", "BitBlt") and pe.imports("GDI32.dll", "GetDIBits") and
        pe.imports("iphlpapi.dll", "GetAdaptersInfo") and
        pe.imports("WS2_32.dll", "connect") and pe.imports("WS2_32.dll", "send")
}
