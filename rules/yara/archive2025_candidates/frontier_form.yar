rule Archive_Feature_FrontierFormLure : archive2025_candidate html
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Observed Frontier-branded third-party form campaign constellation"
    strings:
        $campaign = "frontiermailservicesupdte.weebly.com" ascii nocase
        $provider = "acctedit.frontier.com/forgot-password" ascii nocase
        $action = "//www.weebly.com/weebly/apps/formSubmit.php" ascii nocase
        $method = "method=\"POST\"" ascii nocase
        $email = "name=\"_u783834619867063179\"" ascii
        $password = "name=\"_u579384067984577592\"" ascii
        $label_binding = "for=\"input-579384067984577592\"" ascii
        $label = "Password <span" ascii nocase
    condition:
        filesize >= 0x100 and filesize <= 1MB and
        uint16(0) != 0x5a4d and all of them
}
