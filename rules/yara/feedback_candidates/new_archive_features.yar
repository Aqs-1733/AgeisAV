import "pe"

// Observed static combinations, disabled in every default profile.
// Auxiliary engine alerts are review leads, not verified malware labels.
rule Feedback_Feature_PdfRedirectLinkFarm : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PDF link farm combining redirect parameters with multiple observed upload paths"
    strings:
        $uri = /\/URI[ \t\r\n]*\(/
        $redirect = "/uplcv?utm_term=" ascii nocase
        $formcraft = "/wp-content/plugins/formcraft/file-upload/server/content/files/" ascii nocase
        $superforms = "/wp-content/plugins/super-forms/uploads/php/files/" ascii nocase
    condition:
        filesize >= 8 and filesize <= 16MB and uint32(0) == 0x46445025 and uint8(4) == 0x2D and
        #uri >= 8 and $redirect and $formcraft and $superforms
}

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
