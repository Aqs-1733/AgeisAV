// pe is imported first by pe_features.yar in the explicit candidate profile.
// Observed feature conjunctions only; no claim that runtime effects succeeded.
rule Archive_Feature_NdswHttpClient : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed ndsw gate and HttpClient injection scaffold with XMLHttpRequest"
    strings:
        $gate = "if(ndsw===undefined)" ascii wide
        $client = "var ndsw=true,HttpClient=function()" ascii wide
        $request = "new XMLHttpRequest()" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 2MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_DefenderDisableBatch : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Elevating batch with multiple Defender exclusions, disabled scans and disabled firewall"
    strings:
        $runner = "powershell.exe -command" ascii wide nocase
        $exclude_exe = "Add-MpPreference -ExclusionExtension \".exe\"" ascii wide nocase
        $exclude_bat = "Add-MpPreference -ExclusionExtension \".bat\"" ascii wide nocase
        $script = "Set-MpPreference -DisableScriptScanning $true" ascii wide nocase
        $archive = "Set-MpPreference -DisableArchiveScanning $true" ascii wide nocase
        $firewall = "netsh advfirewall set allprofiles state off" ascii wide nocase
        $elevation = "getadmin.vbs" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_MacroStartupDllStage : feedback_candidate macro heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Word startup path, segmented DLL staging artifact and declared shell invocation"
    strings:
        $startup = "Options.DefaultFilePath(wdStartupPath)" ascii wide
        $invoke = "Application.Run(" ascii wide
        $declare = "Private Declare PtrSafe Function" ascii wide
        $shell = "Alias \"ShellExecuteA\"" ascii wide
        $dll = "\"ta\" & \"tic.d\"" ascii wide
        $stage = "\"als.pumpl\"" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_XllMediaStager : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed XLL project with download/shell imports, staging directory and paired stage-dialog artifacts"
    strings:
        $project = "\\HelloWorldXll.pdb" ascii wide nocase
        $entry = "xlAutoOpen" ascii
        $stage1 = "C:\\ProgramData\\" ascii wide nocase
        $stage2 = "c:/programdata/" ascii wide nocase
        $dialog1 = "DirSyncScheduleDialog" ascii wide
        $dialog2 = "LocalAddForm" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 16MB and pe.is_pe and
        $project and $entry and 1 of ($stage*) and 1 of ($dialog*) and
        pe.imports("urlmon.dll", "URLDownloadToFileW") and
        pe.imports("SHELL32.dll", "ShellExecuteExW")
}

rule Archive_Feature_MailUpgradeFields : feedback_candidate html heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed mail-upgrade form endpoint, paired campaign field names and hidden-identity/password layout"
    strings:
        $form = "<form id=\"fm\" method=\"POST\" action=\"mailb.php\">" ascii wide
        $identity = "name=\"TYRdgbkNLKBIJgyfcXHBK\" type=\"hidden\"" ascii wide
        $password = "type=\"password\" name=\"HGFDSwrtbczyFGDFSfgh\"" ascii wide
        $submit = "type=\"submit\" name=\"TETcuYGOc\"" ascii wide
        $layout = "autocomplete=\"current-password;\"" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_IndoWebShell : feedback_candidate php heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed PHP shell brand, request input, command execution, config credential extraction and defacement-notification endpoint"
    strings:
        $php = "<?php" ascii
        $brand = "IndoXploit" ascii
        $input = "$_POST" ascii
        $command = "shell_exec" ascii
        $extract = "ambilkata" ascii
        $credential = "DB_PASSWORD" ascii
        $notify = "zone-h.com/notify/single" ascii
    condition:
        filesize >= 0x100 and filesize <= 2MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_FarmtechCredentialPost : feedback_candidate html heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Campaign POST endpoint combined with credential bindings, contact form and domain-derived redirect"
    strings:
        $endpoint = "http://farmtechsuppliesnorth.co.uk/wp-admin/includes/image-edt.php" ascii wide
        $post = "type: 'POST'" ascii wide
        $email = "email:email" ascii wide
        $password = "password:password" ascii wide
        $form = "<form id=\"contact\"" ascii wide
        $redirect = "window.location.replace(\"https://www.\"+my_slice)" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_ExternalOleDocCampaign : feedback_candidate document heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Campaign-scoped external OLE document relationship; no exploit success claim"
    strings:
        $namespace = "http://schemas.openxmlformats.org/package/2006/relationships" ascii wide
        $ole = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" ascii wide
        $campaign = "Target=\"https://ishakjohari.com/2/try.doc\"" ascii wide
        $external = "TargetMode=\"External\"" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}
