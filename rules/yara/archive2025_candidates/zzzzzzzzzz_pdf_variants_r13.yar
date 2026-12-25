/* Project-authored PDF feature combinations. No decryption or execution.
 * Candidate similarity is not an independently confirmed malicious label. */

rule Archive_Feature_PdfUplcvSingleCmsVariant : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Uplcv route, UTF-16BE producer, image and numerous link actions with either observed CMS distribution path"
    strings:
        $producer = { 00 77 00 6B 00 68 00 74 00 6D 00 6C 00 74 00 6F 00 70 00 64 00 66 }
        $route = "/uplcv?utm_term=" ascii
        $image = "/Subtype /Image" ascii
        $link = "/Subtype /Link" ascii
        $action = "/S /URI" ascii
        $uri = "/URI (http" ascii
        $cms1 = "/wp-content/plugins/formcraft/file-upload/server/content/files/" ascii
        $cms2 = "/wp-content/plugins/super-forms/uploads/php/files/" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        $producer and $route and $image and #link >= 8 and #action >= 8 and #uri >= 8 and 1 of ($cms*)
}

rule Archive_Feature_PdfStrikQtLinkFarm : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Strik query route, UTF-16BE wkhtmltopdf/Qt markers, image and numerous PDF link actions; experimental campaign similarity"
    strings:
        $producer = { 00 77 00 6B 00 68 00 74 00 6D 00 6C 00 74 00 6F 00 70 00 64 00 66 }
        $route = "/strik?utm_term=" ascii
        $image = "/Subtype /Image" ascii
        $link = "/Subtype /Link" ascii
        $action = "/S /URI" ascii
        $uri = "/URI (http" ascii
        $qt = { 00 51 00 74 00 20 00 34 00 2E 00 38 00 2E 00 37 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        $producer and $route and $image and #link >= 8 and #action >= 8 and #uri >= 8 and $qt
}

rule Archive_Feature_PdfUplcvFeedproxyProducerVariant : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Uplcv Feedproxy redirect chain with UTF-16BE producer and numerous image/link actions, without mandatory CMS co-occurrence"
    strings:
        $producer = { 00 77 00 6B 00 68 00 74 00 6D 00 6C 00 74 00 6F 00 70 00 64 00 66 }
        $route = "/uplcv?utm_term=" ascii
        $image = "/Subtype /Image" ascii
        $link = "/Subtype /Link" ascii
        $action = "/S /URI" ascii
        $uri = "/URI (http" ascii
        $feed = "feedproxy.google.com/~r/" ascii
        $hop = "/~3/" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        $producer and $route and $image and #link >= 8 and #action >= 8 and #uri >= 8 and $feed and $hop
}
