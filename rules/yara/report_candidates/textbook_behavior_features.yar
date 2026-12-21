// Textbook Appendix C, PDF pages 639-640. Source-derived, pending original-byte retest.
// Viewer UI markers alone remain informational; the download/execute conjunction matters.
rule PMA_Feature_Lab15_HiddenDownloader : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Process-viewer facade with hidden textbook download and execution markers"
    strings:
        $fetch = "URLDownloadToFileA" ascii fullword
        $execute = "WinExec" ascii fullword
        $viewer = "Process Viewer v1.3" ascii fullword
        $vendor = "TalonTech Consulting LLC." ascii fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        all of them
}
