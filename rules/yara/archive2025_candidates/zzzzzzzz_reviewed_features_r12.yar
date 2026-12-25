/* Project-authored static combinations from allowlisted R12 evidence; experimental, not independent labels. */

rule Archive_Feature_ManagedKeylogDeletePersistence : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Managed keyboard capture, process-control interface, download, persistence and delayed deletion artifacts"
    strings:
        $g0p0 = "GetAsyncKeyState" ascii wide
        $g1p0 = "NtSetInformationProcess" ascii wide
        $g2p0 = "DownloadData" ascii wide
        $g3p0 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $g4p0 = "cmd.exe /c ping 0 -n 2 & del" wide
        $g5p0 = "OSFullName" ascii wide
    condition:
        filesize >= 128 and filesize <= 16MB and pe.is_pe and
        $g0p0 and
        $g1p0 and
        $g2p0 and
        $g3p0 and
        $g4p0 and
        $g5p0 and
        pe.imports("mscoree.dll", "_CorExeMain")
}

rule Archive_Feature_GoKeylogShellcodeProjectArtifacts : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Specific shellcode-loader build paths paired with keylogger function identifiers"
    strings:
        $g0p0 = "KeyLogWriter" ascii
        $g1p0 = "writeKeyLog" ascii
        $g2p0 = "/shellcodeloading_temp/" ascii
        $g3p0 = "/output/temp.go" ascii
    condition:
        filesize >= 128 and filesize <= 16MB and pe.is_pe and
        $g0p0 and
        $g1p0 and
        $g2p0 and
        $g3p0
}

rule Archive_Feature_AdobeDocumentDologinForm : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: AdobeDocumentDologinForm; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "dologin.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "adobe" ascii nocase
        $g6p0 = "\"email\"" ascii nocase
        $g6p1 = "'email'" ascii nocase
        $g7p0 = "\"button\"" ascii nocase
        $g7p1 = "'button'" ascii nocase
        $g8p0 = "view document" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*) and
        $g8p0
}

rule Archive_Feature_ExcelRebelCredentialPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: ExcelRebelCredentialPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "mattwhitaker.com/wp-content/plugins/radiantthemes-addons/rebel/report-excel.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "\"login\"" ascii nocase
        $g6p1 = "'login'" ascii nocase
        $g7p0 = "\"passwd\"" ascii nocase
        $g7p1 = "'passwd'" ascii nocase
        $g8p0 = "\"signin\"" ascii nocase
        $g8p1 = "'signin'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*) and
        1 of ($g8p*)
}

rule Archive_Feature_IdentityPost2SecretCollection : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: IdentityPost2SecretCollection; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "post2.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "\"onlineid\"" ascii nocase
        $g5p1 = "'onlineid'" ascii nocase
        $g6p0 = "\"password1\"" ascii nocase
        $g6p1 = "'password1'" ascii nocase
        $g7p0 = "\"ssn1\"" ascii nocase
        $g7p1 = "'ssn1'" ascii nocase
        $g8p0 = "\"ssn2\"" ascii nocase
        $g8p1 = "'ssn2'" ascii nocase
        $g9p0 = "\"ssn3\"" ascii nocase
        $g9p1 = "'ssn3'" ascii nocase
        $g10p0 = "\"mmn\"" ascii nocase
        $g10p1 = "'mmn'" ascii nocase
        $g11p0 = "\"answer1\"" ascii nocase
        $g11p1 = "'answer1'" ascii nocase
        $g12p0 = "\"answer2\"" ascii nocase
        $g12p1 = "'answer2'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        1 of ($g5p*) and
        1 of ($g6p*) and
        1 of ($g7p*) and
        1 of ($g8p*) and
        1 of ($g9p*) and
        1 of ($g10p*) and
        1 of ($g11p*) and
        1 of ($g12p*)
}

rule Archive_Feature_OfficeNextPasswordRetry : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OfficeNextPasswordRetry; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "next.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "office" ascii nocase
        $g7p0 = "password is incorrect" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        $g6p0 and
        $g7p0
}

rule Archive_Feature_WellsCloneLocalPostLogin : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: WellsCloneLocalPostLogin; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "./post/login.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "wellsfargo" ascii nocase
        $g6p0 = "\"j_username\"" ascii nocase
        $g6p1 = "'j_username'" ascii nocase
        $g7p0 = "\"j_password\"" ascii nocase
        $g7p1 = "'j_password'" ascii nocase
        $g8p0 = "\"serviceType\"" ascii nocase
        $g8p1 = "'serviceType'" ascii nocase
        $g9p0 = "\"jsenabled\"" ascii nocase
        $g9p1 = "'jsenabled'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*) and
        1 of ($g8p*) and
        1 of ($g9p*)
}

rule Archive_Feature_OwaCarDomainCredentialPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OwaCarDomainCredentialPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "southfloridaexoticcars.com/newowageneral/owa.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "outlook" ascii nocase
        $g6p0 = "microsoft" ascii nocase
        $g7p0 = "\"username\"" ascii nocase
        $g7p1 = "'username'" ascii nocase
        $g8p0 = "\"passwordText\"" ascii nocase
        $g8p1 = "'passwordText'" ascii nocase
        $g9p0 = "\"isUtf8\"" ascii nocase
        $g9p1 = "'isUtf8'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        $g6p0 and
        1 of ($g7p*) and
        1 of ($g8p*) and
        1 of ($g9p*)
}

rule Archive_Feature_OutlookMynakNextPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OutlookMynakNextPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "mynak567al.ru/asdwdwgbhjumnhgb22mar/next.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "outlook" ascii nocase
        $g6p0 = "\"email\"" ascii nocase
        $g6p1 = "'email'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*)
}

rule Archive_Feature_OfficeCosyliNextPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OfficeCosyliNextPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "cosyli234ving.ru/ijuyhtgrfjuyhtgrfedmay/next.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "office" ascii nocase
        $g7p0 = "\"pr\"" ascii nocase
        $g7p1 = "'pr'" ascii nocase
        $g8p0 = "password is incorrect" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        $g6p0 and
        1 of ($g7p*) and
        $g8p0
}

rule Archive_Feature_MultiProviderDijechDocumentPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: MultiProviderDijechDocumentPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "ericamstanley.org/dijech.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "adobe" ascii nocase
        $g6p0 = "dropbox" ascii nocase
        $g7p0 = "\"email\"" ascii nocase
        $g7p1 = "'email'" ascii nocase
        $g8p0 = "view document" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        $g6p0 and
        1 of ($g7p*) and
        $g8p0
}

rule Archive_Feature_OfficeKrishnaValveNextPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OfficeKrishnaValveNextPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "krishnaenterprisevalve.com/bestrostatred/next.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "\"email\"" ascii nocase
        $g6p1 = "'email'" ascii nocase
        $g7p0 = "\"remember-me\"" ascii nocase
        $g7p1 = "'remember-me'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*)
}

rule Archive_Feature_ChaseMaskTokenForm : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: ChaseMaskTokenForm; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "mask.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "chase" ascii nocase
        $g6p0 = "\"rememberMe\"" ascii nocase
        $g6p1 = "'rememberMe'" ascii nocase
        $g7p0 = "\"rsaToken\"" ascii nocase
        $g7p1 = "'rsaToken'" ascii nocase
        $g8p0 = "\"1\"" ascii nocase
        $g8p1 = "'1'" ascii nocase
        $g9p0 = "\"2\"" ascii nocase
        $g9p1 = "'2'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*) and
        1 of ($g8p*) and
        1 of ($g9p*)
}

rule Archive_Feature_RadiantRobeWebmailPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: RadiantRobeWebmailPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "mattwhitaker.com/wp-content/plugins/radiantthemes-addons/robe/reportwebmail.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g4p2 = "method=post " ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "\"email\"" ascii nocase
        $g6p1 = "'email'" ascii nocase
        $g6p2 = "name=email\r" ascii nocase
        $g7p0 = "\"passwd\"" ascii nocase
        $g7p1 = "'passwd'" ascii nocase
        $g7p2 = "name=passwd " ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*)
}

rule Archive_Feature_OfficePleskPdfCredentialPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OfficePleskPdfCredentialPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "wonderful-pare.193-29-187-235.plesk.page//wp-admin/maint/ppp.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "\"username\"" ascii nocase
        $g6p1 = "'username'" ascii nocase
        $g7p0 = "\"pdf2\"" ascii nocase
        $g7p1 = "'pdf2'" ascii nocase
        $g8p0 = "\"pdf1\"" ascii nocase
        $g8p1 = "'pdf1'" ascii nocase
        $g9p0 = "\"email\"" ascii nocase
        $g9p1 = "'email'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*) and
        1 of ($g8p*) and
        1 of ($g9p*)
}

rule Archive_Feature_OfficeGoFileCredentialPost : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OfficeGoFileCredentialPost; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "benhacco.com/gofile/email.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "\"username\"" ascii nocase
        $g6p1 = "'username'" ascii nocase
        $g7p0 = "\"pdf2\"" ascii nocase
        $g7p1 = "'pdf2'" ascii nocase
        $g8p0 = "\"pdf1\"" ascii nocase
        $g8p1 = "'pdf1'" ascii nocase
        $g9p0 = "\"email\"" ascii nocase
        $g9p1 = "'email'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*) and
        1 of ($g8p*) and
        1 of ($g9p*)
}

rule Archive_Feature_OfficeConnectInjectedForm : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OfficeConnectInjectedForm; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "connect.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "\"email\"" ascii nocase
        $g6p1 = "'email'" ascii nocase
        $g7p0 = "new injection" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        $g7p0
}

rule Archive_Feature_OfficeNext1EpsForm : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed credential-submit template conjunction: OfficeNext1EpsForm; static artifacts only, independent malicious label and runtime submission not established"
    strings:
        $g0p0 = "<form" ascii nocase
        $g1p0 = "<input" ascii nocase
        $g2p0 = "\"password\"" ascii nocase
        $g2p1 = "'password'" ascii nocase
        $g3p0 = "next1.php" ascii nocase
        $g4p0 = "\"post\"" ascii nocase
        $g4p1 = "'post'" ascii nocase
        $g4p2 = "method=post>" ascii nocase
        $g5p0 = "microsoft" ascii nocase
        $g6p0 = "\"email\"" ascii nocase
        $g6p1 = "'email'" ascii nocase
        $g7p0 = "\"eps\"" ascii nocase
        $g7p1 = "'eps'" ascii nocase
        $g8p0 = "\"formimage1\"" ascii nocase
        $g8p1 = "'formimage1'" ascii nocase
    condition:
        filesize >= 128 and filesize <= 16MB and uint16(0) != 0x5A4D and
        $g0p0 and
        $g1p0 and
        1 of ($g2p*) and
        $g3p0 and
        1 of ($g4p*) and
        $g5p0 and
        1 of ($g6p*) and
        1 of ($g7p*) and
        1 of ($g8p*)
}
