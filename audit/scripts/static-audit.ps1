[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RepoPath
)

$ErrorActionPreference = 'Stop'

$resolved = (Resolve-Path -LiteralPath $RepoPath).Path
$required = @(
    'inc\turnstile.php',
    'inc\verification.php',
    'inc\whitelist.php',
    'inc\wordpress.php',
    'inc\admin\admin-options.php'
)

foreach ($relative in $required) {
    $candidate = Join-Path $resolved $relative
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "Required plugin file not found: $candidate"
    }
}

function Show-SourceMatches {
    param(
        [string]$Title,
        [string]$RelativePath,
        [string[]]$Patterns
    )

    Write-Host "`n## $Title" -ForegroundColor Cyan
    $path = Join-Path $resolved $RelativePath
    foreach ($pattern in $Patterns) {
        Select-String -LiteralPath $path -Pattern $pattern | ForEach-Object {
            '{0}:{1}: {2}' -f $RelativePath, $_.LineNumber, $_.Line.Trim()
        }
    }
}

Write-Host '# Simple Cloudflare Turnstile focused static review'
Write-Host "Repository: $resolved"

$git = Get-Command git -ErrorAction SilentlyContinue
if ($git -and (Test-Path -LiteralPath (Join-Path $resolved '.git'))) {
    $commit = (& git -C $resolved rev-parse HEAD 2>$null)
    $status = (& git -C $resolved status --short --branch 2>$null)
    Write-Host "Commit: $commit"
    Write-Host "Git: $status"
}

Show-SourceMatches -Title 'Untrusted proxy-header candidates' -RelativePath 'inc\whitelist.php' -Patterns @(
    'HTTP_CF_CONNECTING_IP',
    'HTTP_X_FORWARDED_FOR',
    'HTTP_X_REAL_IP',
    'REMOTE_ADDR'
)

Show-SourceMatches -Title 'Cross-request verification state' -RelativePath 'inc\verification.php' -Patterns @(
    'function cfturnstile_transient_key',
    'function cfturnstile_set_verified',
    'function cfturnstile_get_verified',
    'set_transient',
    'get_transient'
)

Show-SourceMatches -Title 'WordPress login cache and authentication skips' -RelativePath 'inc\wordpress.php' -Patterns @(
    'XMLRPC_REQUEST',
    'REST_REQUEST',
    'cfturnstile_get_verified',
    "cfturnstile_set_verified\( 'cfturnstile_login_checked_"
)

Show-SourceMatches -Title 'Siteverify acceptance and context fields' -RelativePath 'inc\turnstile.php' -Patterns @(
    'data-action',
    'siteverify',
    '\$response->success',
    '\$response->action',
    '\$response->hostname'
)

$adminPath = Join-Path $resolved 'inc\admin\admin-options.php'
$adminLines = Get-Content -LiteralPath $adminPath
$start = 174
$end = [Math]::Min(224, $adminLines.Count - 1)
$adminBody = $adminLines[$start..$end] -join "`n"

Write-Host "`n## Administrator API-test CSRF protection" -ForegroundColor Cyan
if ($adminBody -match 'wp_nonce_field|check_admin_referer|wp_verify_nonce') {
    Write-Host 'Nonce-related call found in the API-test region.' -ForegroundColor Green
} else {
    Write-Host 'RISK: no WordPress nonce call found in the API-test region.' -ForegroundColor Yellow
}

$turnstileText = Get-Content -LiteralPath (Join-Path $resolved 'inc\turnstile.php') -Raw
$contextChecks = @(
    [bool]($turnstileText -match '\$response->action\s*(===|!==|==|!=)'),
    [bool]($turnstileText -match '\$response->hostname\s*(===|!==|==|!=)')
)

Write-Host "`n## Context-validation summary" -ForegroundColor Cyan
Write-Host ('Action comparison present:   {0}' -f $contextChecks[0])
Write-Host ('Hostname comparison present: {0}' -f $contextChecks[1])

Write-Host "`nReview complete. This script only read local source files."

