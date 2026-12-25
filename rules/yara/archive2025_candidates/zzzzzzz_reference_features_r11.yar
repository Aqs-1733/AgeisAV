/*
 * Reviewed conjunctions derived from Yara-Rules/rules, GPL-2.0.
 * Original marker references: botherder / Brian Wallace (RAT_Njrat.yar),
 * Johannes Bader (RAT_Asyncrat.yar), @benkow_ (MALW_Miscelanea_Linux.yar).
 * Upstream commit: 0f93570194a80d2f2032869055808b0ddcdfb360.
 * These are attributed public-derived candidates, not counted as original
 * project-authored rules. Source notices and original files remain in quality/.
 */
rule Archive_Feature_ManagedRemoteDeleteProtocol : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration; public marker references: botherder, Brian Wallace"
        version = "1.0.0"
        description = "Managed remote protocol separator, firewall command and delayed-delete command conjunction"
    strings:
        $protocol = "|'|'|" ascii wide
        $firewall = "netsh firewall" wide
        $os = "OSFullName" ascii wide
        $registry = "DeleteSubKey" ascii wide
        $delete1 = "cmd.exe /k ping 0 & del" wide
        $delete2 = "cmd.exe /c ping 127.0.0.1 & del" wide
        $delete3 = "cmd.exe /c ping 0 -n 2 & del" wide
    condition:
        filesize >= 256 and filesize <= 16MB and pe.is_pe and $protocol and $firewall and
        $os and $registry and 1 of ($delete*) and pe.imports("mscoree.dll", "_CorExeMain")
}

rule Archive_Feature_ManagedRunTaskConfigArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration; public marker reference: Johannes Bader"
        version = "1.0.0"
        description = "Reversed persistence key, message-pack wire markers, sandbox names and client configuration keys"
    strings:
        $run = "\\nuR\\noisreVtnerruC\\swodniW\\tfosorciM\\erawtfoS" wide
        $pack1 = "(ext8,ext16,ex32) type $c7,$c8,$c9" wide
        $pack2 = "(never used) type $c1" wide
        $anti1 = "VIRTUAL" wide
        $anti2 = "vmware" wide
        $anti3 = "VirtualBox" wide
        $anti4 = "SbieDll.dll" wide
        $config1 = "Antivirus" wide
        $config2 = "Pastebin" wide
        $config3 = "HWID" wide
        $config4 = "Installed" wide
        $config5 = "Pong" wide
        $config6 = "Performance" wide
    condition:
        filesize >= 256 and filesize <= 16MB and pe.is_pe and $run and $pack1 and $pack2 and
        all of ($anti*) and 4 of ($config*) and pe.imports("mscoree.dll", "_CorExeMain")
}

rule Archive_Feature_LinuxVersionProtocolArtifacts : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration; public marker reference: @benkow_"
        version = "1.0.0"
        description = "ELF header and two reviewed legacy bot protocol/version artifacts"
    strings:
        $brand = "3AES" ascii
        $version = "VERSONEX" ascii
    condition:
        filesize >= 64 and filesize <= 16MB and uint32(0) == 0x464c457f and all of them
}
