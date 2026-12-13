// Offline review only. Common legacy browser libraries may also match.
rule Review_Script_LegacyBrowserActivity {
    strings:
        $client = "ActiveXObject" nocase
        $request = "XMLHTTP" nocase
        $eval = "eval(" nocase
        $cookie = "document.cookie" nocase
        $redirect = "location.replace" nocase
    condition:
        filesize <= 2MB and all of them
}

rule Review_Android_ManifestAndDex {
    strings:
        $manifest = "AndroidManifest.xml"
        $dex = "classes.dex"
    condition:
        uint32(0) == 0x04034b50 and all of them
}

// Describes the file layout. An absolute form URL can be legitimate.
rule Review_HTML_InlineLoginForm {
    strings:
        $form = "<form" nocase
        $password = /type\s{0,16}=\s{0,16}["']?password\b/ nocase
        $post = /method\s{0,16}=\s{0,16}["']?post\b/ nocase
        $url = /action\s{0,16}=\s{0,16}["']?https?:\/\// nocase
        $image = "data:image/" nocase
    condition:
        filesize <= 2MB and all of them
}
