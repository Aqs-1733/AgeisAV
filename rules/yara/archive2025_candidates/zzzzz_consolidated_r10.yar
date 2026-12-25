rule Archive_Feature_EmbeddedP2PLures : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Embedded shared-file lure list, service identity and persistence artifact, not a filename/hash rule"
    strings:
        $identity = "Microsoft I Service" ascii wide
        $game = "\\3D Gamestudio Updatepatch for A6.exe" ascii wide
        $application = "\\Adobe_After_Effects_5.0_Crack_Serial.exe" ascii wide
        $run = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
    condition:
        filesize >= 0x100 and filesize <= 16MB and pe.is_pe and all of them and
        pe.imports("advapi32.dll", "RegSetValueExA")
}

rule Archive_Feature_KeylogRemoteThread : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Keylog output artifact with remote-memory/thread and registry-write capabilities"
    strings:
        $output = "keylog.txt" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 8MB and pe.is_pe and $output and
        pe.imports("ntdll.dll", "RtlCreateUserThread") and
        pe.imports("KERNEL32.dll", "CreateRemoteThread") and
        pe.imports("KERNEL32.dll", "VirtualAllocEx") and
        pe.imports("KERNEL32.dll", "WriteProcessMemory") and
        pe.imports("ADVAPI32.dll", "RegSetValueExA")
}

rule Archive_Feature_MusnscerCredentialPost : feedback_candidate html heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed Microsoft-resource credential form, Ajax POST and campaign endpoint"
    strings:
        $endpoint = "musnsceruk3v.co.uk/vb/next.php" ascii wide
        $brand = "secure.aadcdn.microsoftonline-p.com" ascii wide
        $form = "<form" ascii wide nocase
        $contact1 = "id=\"contact\"" ascii wide nocase
        $contact2 = "id='contact'" ascii wide nocase
        $type1 = "type=\"password\"" ascii wide nocase
        $type2 = "type='password'" ascii wide nocase
        $name1 = "name=\"password\"" ascii wide nocase
        $name2 = "name='password'" ascii wide nocase
        $ajax1 = "$.ajax" ascii wide
        $ajax2 = "$.post" ascii wide
        $post1 = "'POST'" ascii wide nocase
        $post2 = "\"POST\"" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 2MB and uint16(0) != 0x5a4d and
        $endpoint and $brand and $form and 1 of ($contact*) and 1 of ($type*) and
        1 of ($name*) and 1 of ($ajax*) and 1 of ($post*)
}

rule Archive_Feature_JonassingCredentialPost : feedback_candidate html heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed Microsoft-resource credential form, Ajax POST and Jonassing endpoint"
    strings:
        $endpoint = "jonassing.cc/hello/database.php" ascii wide
        $brand = "logincdn.msauth.net" ascii wide
        $form = "<form" ascii wide nocase
        $contact1 = "id=\"contact\"" ascii wide nocase
        $contact2 = "id='contact'" ascii wide nocase
        $type1 = "type=\"password\"" ascii wide nocase
        $type2 = "type='password'" ascii wide nocase
        $name1 = "name=\"password\"" ascii wide nocase
        $name2 = "name='password'" ascii wide nocase
        $ajax1 = "$.ajax" ascii wide
        $ajax2 = "$.post" ascii wide
        $post1 = "'POST'" ascii wide nocase
        $post2 = "\"POST\"" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 2MB and uint16(0) != 0x5a4d and
        $endpoint and $brand and $form and 1 of ($contact*) and 1 of ($type*) and
        1 of ($name*) and 1 of ($ajax*) and 1 of ($post*)
}

rule Archive_Feature_FormspreeCredentialPost : feedback_candidate html heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Specific Formspree endpoint with Microsoft-resource credential form and Ajax POST"
    strings:
        $endpoint = "formspree.io/f/mnqlkdov" ascii wide
        $brand = "aadcdn.msauth.net" ascii wide
        $form = "<form" ascii wide nocase
        $contact1 = "id=\"contact\"" ascii wide nocase
        $contact2 = "id='contact'" ascii wide nocase
        $type1 = "type=\"password\"" ascii wide nocase
        $type2 = "type='password'" ascii wide nocase
        $name1 = "name=\"password\"" ascii wide nocase
        $name2 = "name='password'" ascii wide nocase
        $ajax1 = "$.ajax" ascii wide
        $ajax2 = "$.post" ascii wide
        $post1 = "'POST'" ascii wide nocase
        $post2 = "\"POST\"" ascii wide nocase
    condition:
        filesize >= 0x100 and filesize <= 2MB and uint16(0) != 0x5a4d and
        $endpoint and $brand and $form and 1 of ($contact*) and 1 of ($type*) and
        1 of ($name*) and 1 of ($ajax*) and 1 of ($post*)
}
