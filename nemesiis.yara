rule EXPL_NemesIIS_CVE_2026_142748_HTTP_Request
{
    meta:
        description = "Detects HTTP request patterns associated with NemesIIS (CVE-2026-142748) exploitation attempts in web logs."
        author = "AI Assistant"
        date = "2026-12-14"
        reference = "CVE-2026-142748"
        reference_url = "https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerability-impacting-aspnet-and-net-framework-requires-immediate-patching"
        confidence = "Medium-High (Based on public PoC patterns)"

    strings:
        // 1. Core trigger feature: Cookieless session token format
        $cookieless = /\/\(X\([A-Z]\)\)\//

        // 2. Path traversal feature: A large number of consecutive three-dot segments
        // Match "..." sequences that appear at least 5 times
        $traversal = /(?:\/\.\.\.){5,}/

        // 3. Code injection feature: URL-encoded curly quotes or line separators (VB.NET code injection point)
        // Match URL-encoded U+201D (curly quote), U+2028 (line separator), or U+201C (left curly quote)
        $encoded_quote = /%E2%80%9[CD]/ nocase
        $encoded_sep = /%E2%80%A8/ nocase

        // 4. Carrier file feature: Attempt to access WinSxS directory or aspnet_webadmin
        $winsxs = "aspnet_webadmin" nocase
        $winsxs_path = "Windows/WinSxS" nocase

        // 5. Known marker strings in public PoCs
        $marker = "NEMESIIS-R" nocase

    condition:
        // Core logic: Must contain cookieless token AND path traversal
        // AND must contain at least one of the encoded special characters or carrier file features
        $cookieless and $traversal and (1 of ($encoded_*) or $winsxs or $winsxs_path or $marker)
}
