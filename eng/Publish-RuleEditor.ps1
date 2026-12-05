#Requires -Version 7.2
[CmdletBinding()]
param([switch] $SkipBuild, [switch] $Check)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$project = Join-Path $PSScriptRoot 'RuleEditor.Regex'
$editor = Join-Path $root 'docs/rule-editor.html'

if (!$SkipBuild) {
    dotnet publish (Join-Path $project 'RuleEditor.Regex.csproj') -c Release
}

$framework = Join-Path $project 'bin/Release/net10.0/publish/wwwroot/_framework'
$loader = [IO.File]::ReadAllText((Join-Path $framework 'dotnet.js'))
$boot = [regex]::Match($loader, '(?s)/\*json-start\*/(.*?)/\*json-end\*/')
if (!$boot.Success) { throw 'Could not find the published .NET boot manifest.' }
$resources = (ConvertFrom-Json -AsHashtable $boot.Groups[1].Value).resources
[string[]] $names = @('dotnet.js')
foreach ($group in $resources.Values) {
    if ($group -is [array]) { $names += $group.name }
}
[Array]::Sort($names, [StringComparer]::Ordinal)
$entries = foreach ($name in $names) {
    $raw = Join-Path $framework $name
    if (!(Test-Path -LiteralPath $raw -PathType Leaf)) { throw "Missing .NET asset $name." }
    $buffer = [IO.MemoryStream]::new()
    try {
        $gzip = [IO.Compression.GZipStream]::new($buffer, [IO.Compression.CompressionLevel]::SmallestSize, $true)
        try { $gzip.Write([IO.File]::ReadAllBytes($raw)) }
        finally { $gzip.Dispose() }
        '    "' + $name + '":"' + [Convert]::ToBase64String($buffer.ToArray()) + '"'
    } finally {
        $buffer.Dispose()
    }
}

$restore = Get-Content -Raw (Join-Path $project 'obj/project.assets.json') | ConvertFrom-Json -AsHashtable
$runtimePack = $restore.libraries.Keys | Where-Object { $_ -like 'Microsoft.NETCore.App.Runtime.Mono.browser-wasm/*' } | Select-Object -First 1
if (!$runtimePack) {
    $runtimePack = $restore.project.frameworks.'net10.0'.downloadDependencies |
        Where-Object { $_.name -eq 'Microsoft.NETCore.App.Runtime.Mono.browser-wasm' } |
        ForEach-Object { $_.name + '/' + ($_.version -split '[,\[\]]' | Where-Object { $_ } | Select-Object -First 1).Trim() }
}
if (!$runtimePack) { throw 'Could not find the .NET browser runtime pack.' }
$pack = $restore.packageFolders.Keys | ForEach-Object { Join-Path $_ $runtimePack.ToLowerInvariant() } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Container } | Select-Object -First 1
if (!$pack) { throw "Could not find the restored .NET browser runtime at $runtimePack." }
$license = ConvertTo-Json -Compress -EscapeHandling EscapeHtml -InputObject ([ordered] @{
    license = [IO.File]::ReadAllText((Join-Path $pack 'LICENSE.TXT'))
    thirdPartyNotices = [IO.File]::ReadAllText((Join-Path $pack 'THIRD-PARTY-NOTICES.TXT'))
})
$lf = [string][char]10
$payload = '{' + $lf + '  "files": {' + $lf + ($entries -join (',' + $lf)) + $lf + '  },' +
    $lf + '  ' + $license.Substring(1) + $lf

$html = [IO.File]::ReadAllText($editor)
$marker = [regex]::Match($html, '(?s)(<!-- BEGIN SIFT REGEX RUNTIME -->\s*<script type="application/json" id="sift-regex-runtime">).*?(</script>\s*<!-- END SIFT REGEX RUNTIME -->)')
if (!$marker.Success) { throw 'The rule editor has no .NET regex runtime marker.' }
$updated = $html.Substring(0, $marker.Index) + $marker.Groups[1].Value + $payload + $marker.Groups[2].Value +
    $html.Substring($marker.Index + $marker.Length)
if ($Check -and $updated -cne $html) { throw 'The .NET regex bundle is out of date. Run eng/Publish-RuleEditor.ps1.' }
if (!$Check -and $updated -cne $html) { [IO.File]::WriteAllText($editor, $updated) }
Write-Host "Rule editor .NET regex bundle verified ($($names.Count) files)."
