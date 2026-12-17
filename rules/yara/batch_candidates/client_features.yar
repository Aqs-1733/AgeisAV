import "pe"

rule Feedback_Feature_PingPongClient : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed client project path with network, temporary process and delayed self-delete features"
    strings:
        $project = "\\ping_pong\\" ascii wide nocase
        $command = "cmd.exe /C ping -w " ascii wide nocase
        $delete = " > Nul & Del " ascii wide nocase
    condition:
        filesize >= 0x40 and filesize <= 16MB and pe.is_pe and
        $project and $command and $delete and
        pe.imports("KERNEL32.dll", "CreateProcessA") and
        pe.imports("KERNEL32.dll", "GetTempFileNameA") and
        pe.imports("SHELL32.dll", "ShellExecuteA") and
        pe.imports("WS2_32.dll", "connect") and pe.imports("WS2_32.dll", "recv")
}
