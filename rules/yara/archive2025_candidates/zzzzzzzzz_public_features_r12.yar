/* Attributed marker conjunctions derived from Yara-Rules/rules, GPL-2.0.
 * Upstream commit 0f93570194a80d2f2032869055808b0ddcdfb360.
 * Original authors are named per rule; original source notices remain in quality/public_candidates.
 * Public-derived candidates are not counted as original project-authored rules. */

rule Archive_Feature_FortisCommandRouteArtifacts : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration; marker references: J from THL"
        version = "1.0.0"
        description = "Command polling, registration, executable and module retrieval routes in one PE"
    strings:
        $g0p0 = "?get&version" ascii
        $g1p0 = "?reg&ver=" ascii
        $g2p0 = "?get&exe" ascii
        $g3p0 = "?get&download" ascii
        $g4p0 = "?get&module" ascii
        $g5p0 = "&comp=" ascii
        $g6p0 = "&addinfo=" ascii
    condition:
        filesize >= 128 and filesize <= 16MB and pe.is_pe and
        $g0p0 and
        $g1p0 and
        $g2p0 and
        $g3p0 and
        $g4p0 and
        $g5p0 and
        $g6p0
}

rule Archive_Feature_ShifuRelaunchArtifacts : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration; marker references: McAfee Labs"
        version = "1.0.0"
        description = "Relaunch command and executable-redirection artifacts with registry/hash interface names"
    strings:
        $g0p0 = "RegCreateKeyA" ascii
        $g1p0 = "CryptCreateHash" ascii
        $g2p0 = "/c start \"\" \"%s\" %s" wide
        $g3p0 = "cmd.exe" wide
        $g4p0 = "SndVol.exe" wide
        $g5p0 = "RedirectEXE" wide
    condition:
        filesize >= 128 and filesize <= 16MB and pe.is_pe and
        $g0p0 and
        $g1p0 and
        $g2p0 and
        $g3p0 and
        $g4p0 and
        $g5p0
}

rule Archive_Feature_SakulaLauncherDeleteArtifacts : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration; marker references: Airbus Defence and Space Cybersecurity CSIRT - Yoann Francou"
        version = "1.0.0"
        description = "Update identity, launch command and delayed self-deletion command"
    strings:
        $g0p0 = "%d_of_%d_for_%s_on_%s" ascii
        $g1p0 = "/c ping 127.0.0.1 & del /q \"%s\"" ascii
        $g2p0 = "cmd.exe /c rundll32 \"%s\"" ascii
        $g3p0 = "CCPUpdate" ascii
    condition:
        filesize >= 128 and filesize <= 16MB and pe.is_pe and
        $g0p0 and
        $g1p0 and
        $g2p0 and
        $g3p0
}

rule Archive_Feature_NetPassDriverUpdateArtifacts : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration; marker references: Katie Kleemola"
        version = "1.0.0"
        description = "Named driver with paired remote download and update command templates"
    strings:
        $g0p0 = "NetPass Update" ascii
        $g1p0 = "%s:DOWNLOAD" ascii
        $g2p0 = "%s:UPDATE" ascii
        $g3p0 = "beep.sys" wide
        $g4p0 = "BEEP Driver" wide
    condition:
        filesize >= 128 and filesize <= 16MB and pe.is_pe and
        $g0p0 and
        $g1p0 and
        $g2p0 and
        $g3p0 and
        $g4p0
}

rule Archive_Feature_AthenaStatusCommandArtifacts : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration; marker references: Brian Wallace; Jason Jones"
        version = "1.0.0"
        description = "Paired bot status schemas with file-search and network attack command identifiers"
    strings:
        $g0p0 = "|type:on_exec|uid:%s|priv:%s|arch:x%s|gend:%s|cores:%i|os:%s|ver:%s|net:%s|" ascii
        $g1p0 = "|type:repeat|uid:%s|ram:%ld|bk_killed:%i|bk_files:%i|bk_keys:%i|busy:%s|" ascii
        $g2p0 = "filesearch.stop" ascii
        $g3p0 = "rapidget" ascii
        $g4p0 = "slowloris" ascii
        $g5p0 = "rudy" ascii
    condition:
        filesize >= 128 and filesize <= 16MB and pe.is_pe and
        $g0p0 and
        $g1p0 and
        $g2p0 and
        $g3p0 and
        $g4p0 and
        $g5p0
}

rule Archive_Feature_TsuLoaderArgumentArtifacts : feedback_candidate heuristic
{
    meta:
        author = "AegisAV course integration; marker references: Florian Roth"
        version = "1.0.0"
        description = "Potentially unwanted loader identity and argument-resource handling; corroboration required"
    strings:
        $g0p0 = "Error %u while loading TSU.DLL %ls" ascii
        $g1p0 = "GetModuleFileName() failed => %u" ascii
        $g2p0 = "TSULoader.exe" wide
        $g3p0 = "\\StringFileInfo\\%04x%04x\\Arguments" wide
        $g4p0 = "Tsu%08lX.dll" wide
    condition:
        filesize >= 128 and filesize <= 16MB and pe.is_pe and
        $g0p0 and
        $g1p0 and
        $g2p0 and
        $g3p0 and
        $g4p0
}
