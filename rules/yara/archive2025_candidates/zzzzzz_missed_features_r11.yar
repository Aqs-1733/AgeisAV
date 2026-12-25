rule Archive_Feature_PasswordGuardInjectionArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Internal PasswordGuard artifacts combined with remote-memory and registry-write capabilities"
    strings:
        $image = "PasswordGuard.exe" ascii wide nocase
        $code = "InjectCode" ascii wide
        $data = "InjectData" ascii wide
        $registry = "Software\\Soft\\DownloadWWW\\" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 16MB and pe.is_pe and all of them and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.imports("advapi32.dll", "RegSetValueExA")
}

rule Archive_Feature_MercurialCollectionArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Managed Mercurial collection markers and browser credential artifacts; no webhook token is required"
    strings:
        $brand = "Mercurial Grabber" ascii wide
        $reference = "github.com/nightfallgt/mercurial-grabber" ascii wide
        $method = "StealPasswords" ascii wide
        $database = "\\Google\\Chrome\\User Data\\default\\Login Data" ascii wide
        $output = "\\passwords.txt" ascii wide
        $cookie = ".ROBLOSECURITY" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 16MB and pe.is_pe and all of them and
        pe.imports("mscoree.dll", "_CorExeMain")
}

rule Archive_Feature_DelphiKeylogCommandArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Keylog and remote-download command protocol artifacts with keyboard and download capabilities"
    strings:
        $keylog = "![keyloggerlogs]" ascii wide
        $download = "![download_and_execute]" ascii wide
        $reply = "[+] Download & Execute : OK" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 8MB and pe.is_pe and all of them and
        pe.imports("user32.dll", "GetAsyncKeyState") and
        pe.imports("URLMON.dll", "URLDownloadToFileW") and
        pe.imports("shell32.dll", "ShellExecuteW")
}

rule Archive_Feature_CcsuRemoteCommandArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Managed CCSU client resources with remote command and download protocol markers"
    strings:
        $resource = "CCSURAT_Client.ClientMainForm.resources" ascii wide
        $client = "CCSURAT-Client.exe" ascii wide
        $open = "[[CMD]]" ascii wide
        $close = "[[/CMD]]" ascii wide
        $download = "DOWNLOADRUN" ascii wide
        $run = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 8MB and pe.is_pe and all of them and
        pe.imports("mscoree.dll", "_CorExeMain")
}

rule Archive_Feature_DcSendFilePluginArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Managed send-file plugin build artifact, shell launch and mutex/persistence markers"
    strings:
        $build = "\\DcRat\\Binaries\\Release\\Plugins\\SendFile.pdb" ascii wide
        $shell = "/c start /b powershell " ascii wide
        $mutex = "AppMutex" ascii wide
        $close = "CloseMutex" ascii wide
        $run = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 8MB and pe.is_pe and all of them and
        pe.imports("mscoree.dll", "_CorDllMain")
}

rule Archive_Feature_SbuddyCollectionArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Managed browser/mail/wallet collector namespaces with an explicit webhook upload method"
    strings:
        $chromium = "sBuddy.Stealer.Browsers.Chromium" ascii
        $gecko = "sBuddy.Stealer.Browsers.Gecko" ascii
        $wallet = "sBuddy.Stealer.Wallets" ascii
        $outlook = "GrabOutlook" ascii
        $sender = "SendDiscordWebhookMultipart" ascii
    condition:
        filesize >= 0x100 and filesize <= 16MB and pe.is_pe and all of them and
        pe.imports("mscoree.dll", "_CorExeMain")
}

rule Archive_Feature_PdfUplcvCmsLinkFarm : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Specific SEO redirect route with numerous URI actions, image/link annotations and two CMS distribution paths"
        reference = "https://asec.ahnlab.com/en/28431/"
    strings:
        $route = "/uplcv?utm_term=" ascii
        $action = "/S /URI" ascii
        $link = "/Subtype /Link" ascii
        $image = "/Subtype /Image" ascii
        $formcraft = "/wp-content/plugins/formcraft/file-upload/server/content/files/" ascii
        $superforms = "/wp-content/plugins/super-forms/uploads/php/files/" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        $route and $link and $image and $formcraft and $superforms and #action >= 8
}

rule Archive_Feature_PdfUplcvFeedproxyLure : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Feedproxy SEO redirect route with image/link annotations and corroborating CMS distribution links"
        reference = "https://www.trendmicro.com/vinfo/us/threat-encyclopedia/malware/trojan.pdf.phish.ft"
    strings:
        $route = "/uplcv?utm_term=" ascii
        $feed = "feedproxy.google.com/~r/" ascii
        $hop = "/~3/" ascii
        $action = "/S /URI" ascii
        $link = "/Subtype /Link" ascii
        $image = "/Subtype /Image" ascii
        $cms1 = "/wp-content/plugins/formcraft/file-upload/server/content/files/" ascii
        $cms2 = "/wp-content/plugins/super-forms/uploads/php/files/" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        $route and $feed and $hop and $link and $image and 1 of ($cms*) and #action >= 8
}
