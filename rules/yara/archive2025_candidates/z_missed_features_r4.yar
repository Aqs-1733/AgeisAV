// pe is imported first by pe_features.yar in this explicitly scoped candidate bank.
// Experimental static feature constellations. No observed runtime execution claim.
rule Archive_Feature_PowerShellKeylogMail : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Key-state capture interfaces with PowerShell interop, log artifact and mail attachment command"
    strings:
        $interop = "Add-Type" ascii wide nocase
        $library = "user32.dll" ascii wide nocase
        $key = "GetAsyncKeyState" ascii wide
        $state = "GetKeyboardState" ascii wide
        $unicode = "ToUnicode" ascii wide
        $log = "keylogger.txt" ascii wide nocase
        $mail = "send-mailmessage" ascii wide nocase
        $attachment = "-Attachment $Path" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_SaintgangCollection : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed managed project, credential collection outputs and paired campaign endpoints"
    strings:
        $project = "\\saintgang.pdb" ascii wide nocase
        $passwords = "\\FilteredPasswords.txt" ascii wide
        $discord = "\\Discord\\Tokens.txt" ascii wide
        $filezilla = "\\FileZilla\\Accounts.txt" ascii wide
        $staging = "C:\\ProgramData\\MSCenter" ascii wide nocase
        $receive = "http://f0591243.xsph.ru/receive.php?" ascii wide
        $allowlist = "http://f0591243.xsph.ru/whitelisted.txt" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 16MB and pe.is_pe and
        pe.imports("mscoree.dll", "_CorExeMain") and all of them
}

rule Archive_Feature_ExternalMhtmlOleCampaign : feedback_candidate document heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Campaign-scoped external MHTML OLE relationship; does not prove exploitation"
    strings:
        $namespace = "http://schemas.openxmlformats.org/package/2006/relationships" ascii wide
        $ole = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" ascii wide
        $campaign = "mhtml:https://fidlasdwdsa.online/" ascii wide nocase
        $external = "TargetMode=\"External\"" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_AjaxCredentialPost : feedback_candidate html heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed off-site POST destination, credential bindings, retry text and domain-derived brand image"
    strings:
        $endpoint = "https://sexscape.org/post/post.php" ascii wide
        $post = "type: 'POST'" ascii wide
        $email = "email:email" ascii wide
        $password = "password:password" ascii wide
        $input = "id=\"password\" name=\"pdf2\"" ascii wide
        $error = "Invalid Password.! Please Enter your correct Password" ascii wide
        $brand = "https://logo.clearbit.com/\"+my_slice" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}
