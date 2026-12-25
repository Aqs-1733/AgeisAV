// Consolidated observations from the completed first-batch feature cache.
// Each rule remains an opt-in feature candidate, without an automatic verdict.
rule Archive_Feature_ClientKeylogPasswords : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Managed client with paired keylogger and browser/VPN credential-target namespaces"
    strings:
        $keylog = "Client.Modules.Keylogger" ascii wide
        $browser = "Client.Modules.Passwords.Targets.Browsers.Chromium" ascii wide
        $vpn = "Client.Modules.Passwords.Targets.VPN" ascii wide
        $history = "GetKeylogsHistory" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("mscoree.dll", "_CorExeMain")
}

rule Archive_Feature_PsiXCollectorArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PsiX project with paired collection controls, keylogging state and observed fallback endpoint"
    strings:
        $project = "\\NoName\\PsiX\\obj\\x86\\Release\\source2.pdb" ascii wide
        $password = "GetSteallerPasswords" ascii wide
        $history = "GetKeylogs" ascii wide
        $state = "KeyLogger already works" ascii wide
        $endpoint = "http://getreserv.su/safedomain.txt" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("mscoree.dll", "CLRCreateInstance") and pe.imports("mscoree.dll", "CorBindToRuntimeEx")
}

rule Archive_Feature_User32BatchPolicyStage : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Embedded batch staging with input-disable and multiple system-policy restrictions"
    strings:
        $stage = "copy %0 %WinDir%\\user32dll.bat > nul" ascii wide nocase
        $keyboard = "rundll32 keyboard,disable > nul" ascii wide nocase
        $mouse = "rundll32 mouse,disable > nul" ascii wide nocase
        $policy1 = "Policies\\System /v DisableRegistryTools /t REG_DWORD /d 1" ascii wide nocase
        $policy2 = "Policies\\Explorer /v NoViewOnDrive /t REG_DWORD /d 67108863" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("KERNEL32.dll", "CreateProcessA") and pe.imports("KERNEL32.dll", "WriteFile") and
        pe.imports("SHELL32.dll", "ShellExecuteExA")
}

rule Archive_Feature_TermServiceWinsArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Startup link, terminal-service stage and paired persistence artifacts with network/shell capabilities"
    strings:
        $startup = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\wins.lnk" ascii wide
        $stage = "CMD /C Attrib +H +S +R %SystemRoot%\\System32\\termsrvs.dll" ascii wide nocase
        $script = "Microsoft\\3389.bat" ascii wide
        $run1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\\360safo" ascii wide
        $run2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\\360sofe" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("WININET.dll", "InternetReadFile") and pe.imports("SHELL32.dll", "ShellExecuteA") and
        pe.imports("ADVAPI32.dll", "RegSetValueExA")
}

rule Archive_Feature_OptimOleIframeArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Single OPTIM section with campaign iframe, OLE/MHTML and script self-path artifacts"
    strings:
        $iframe = "<iframe src=http://www.q520.cn/88/index.htm width=100 height=100 frameborder=0></iframe>" ascii wide
        $object = "<OBJECT type=\"application/x-oleobject\"CLASSID=\"CLSID:" ascii wide
        $mhtml = "ms-its:mhtml:file://" ascii wide
        $self = "WScript.ScriptFullName" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and pe.number_of_sections == 1 and
        pe.sections[0].name == "OPTIM" and all of them
}

rule Archive_Feature_IotMultiEndpointBundle : feedback_candidate executable heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed multi-endpoint exploitation strings and campaign binaries, without executing requests"
    strings:
        $thinkphp = "pp/invokefunction&function=call_user_func_array&vars[0]=shell_exec" ascii
        $hnap = "SOAPAction: http://purenetworks.com/HNAP1/`cd /tmp" ascii
        $endpoint = "http://209.141.42.149/bins/os.x86" ascii
        $upnp = "<NewDownloadURL>$(echo HUAWEIUPNP)" ascii
    condition:
        filesize >= 0x100 and filesize <= 4MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_PhpSpyCommandConsole : feedback_candidate php heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed PHP console brand, command handler, downloader list and eval-panel artifact"
    strings:
        $php = "<?php" ascii
        $brand = "P.h.p.S.p.y" ascii
        $handler = "$res = @shell_exec($cfe);" ascii
        $downloaders = "$downloaders = array('wget','fetch','lynx','links','curl','get','lwp-mirror');" ascii
        $eval = "'title'=>'Eval PHP Code'" ascii
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_XiaodiAttachedTemplate : feedback_candidate document heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Campaign-scoped external macro-template relationship; no macro execution claim"
    strings:
        $relation = "/relationships/attachedTemplate\" Target=\"" ascii wide
        $target = "Target=\"http://www.xiaodi8.com/1.dotm" ascii wide
        $external = "TargetMode=\"External\"" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_SvchostDropPathScript : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed svchost-named drop artifact with shell creation and hidden DropPath launch"
    strings:
        $name = "DropFileName = \"svchost.exe\"" ascii wide
        $shell = "Set WSHshell = CreateObject(\"WScript.Shell\")" ascii wide
        $launch = "WSHshell.Run DropPath, 0" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 2MB and uint16(0) != 0x5a4d and all of them
}
