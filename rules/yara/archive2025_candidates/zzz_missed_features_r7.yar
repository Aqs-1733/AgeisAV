// Static observations from missed files in the first 10,000-file batch.
// These conjunctions recognize capabilities/artifacts, not successful behavior.
rule Archive_Feature_BlackshadesReportArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "VB report protocol, campaign mutex and endpoint without requiring one build-machine path"
    strings:
        $mutex = "SPY_NET_RATMUTEX" ascii wide
        $report1 = "FORM_GRABBER_REPORT" ascii wide
        $report2 = "PASSWORDS_REPORT" ascii wide
        $report3 = "KEYLOGGER_REPORT" ascii wide
        $endpoint = "/cmd.php?key=" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("MSVBVM60.DLL", "DllFunctionCall")
}

rule Archive_Feature_OnionCommandClient : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Specific command endpoint plus network, registry-write and file-write imports; no diagnostic-string requirement"
    strings:
        $endpoint = "http://pm2pavba27wr4m34.onion/command.txt" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("WS2_32.dll", "connect") and pe.imports("WS2_32.dll", "recv") and
        pe.imports("ADVAPI32.dll", "RegSetValueExA") and pe.imports("KERNEL32.dll", "WriteFile")
}

rule Archive_Feature_BbcctNetworkCleanup : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed bbcct staging/debug and cleanup artifacts with network-read and shell interfaces"
    strings:
        $program = "c:\\bbcct.exe" ascii wide nocase
        $debug = "c:\\filedebug" ascii wide nocase
        $cleanup = "del .\\killit.bat > nul" ascii wide nocase
        $thread = "PassWord_Thread" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("wininet.dll", "InternetReadFile") and pe.imports("shell32.dll", "ShellExecuteA") and
        pe.imports("wsock32.dll", "connect")
}

rule Archive_Feature_UserFormTempStage : feedback_candidate macro heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "VBA user-form sourced temp-stage expression, stream object and hidden WinExec call"
    strings:
        $form = "Attribute VB_Name = \"UserForm1\"" ascii wide
        $stream = "Set qw = CreateObject(\"ADODB.Stream\")" ascii wide
        $stage = "vbn = Enco(Environ(\"temp\") & UserForm1.Caption, UserForm1.TextBox1.Value)" ascii wide
        $invoke = "WinExec Environ(\"temp\") & UserForm1.Caption, SW_HIDE" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_DatopMacroCampaign : feedback_candidate document heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "OLE document with segmented campaign endpoint, download token and paired Datop stage artifacts"
    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $download = "URLDownloadT" ascii wide
        $endpoint = "\"s://d\"&\"ongarza.com/gJW5ma382Z/x.h\"" ascii wide
        $stage1 = ":\\Datop\\good.good\",0,5)" ascii wide
        $stage2 = ":\\Datop\\good1.good\",0,5)" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 2MB and $ole at 0 and all of them
}

rule Archive_Feature_PirateInjectorArtifacts : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Managed injector project, observed injection resource, webhook prefix and download capability"
    strings:
        $project = "\\PirateStealer-main\\src\\Injector\\PirateStealer\\obj\\Debug\\PirateStealer.pdb" ascii wide
        $name = "PirateMonsterInjector" ascii wide
        $resource = "https://raw.githubusercontent.com/Stanley-GF/PirateStealer/main/src/Injection/injection" ascii wide
        $webhook = "https://discord.com/api/webhooks/" ascii wide
        $download = "DownloadString" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("mscoree.dll", "_CorExeMain")
}

rule Archive_Feature_WorkContextPowerShellStage : feedback_candidate document heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "SOAP WorkContext with observed PowerShell download and temp-stage start expressions"
    strings:
        $envelope = "<soapenv:Envelope" ascii wide
        $context = "http://bea.com/2004/06/soap/workarea/" ascii wide
        $download = "powershell (new-object System.Net.WebClient).DownloadFile(" ascii wide nocase
        $endpoint = "http://fk.openyourass.club/download.exe" ascii wide
        $launch = ";start %SystemRoot%/Temp/whdwfkwirutkqzl31995.exe" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 1MB and uint16(0) != 0x5a4d and all of them
}

rule Archive_Feature_TelemetryFodhelperStage : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Telemetry task-name artifact combined with fodhelper staging and copy/process capabilities"
    strings:
        $task = "\\Microsoft\\TelemetryServices" ascii wide
        $helper = "\\fodhelper.exe" ascii wide
        $scheduler = "C:\\Windows\\System32\\schtasks.exe" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 4MB and pe.is_pe and all of them and
        pe.imports("KERNEL32.dll", "CopyFileW") and pe.imports("KERNEL32.dll", "CreateProcessW") and
        pe.imports("SHELL32.dll", "SHGetFolderPathW")
}
