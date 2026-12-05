#Requires -Version 7.2
[CmdletBinding()]
param([switch] $Check)

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$core = Join-Path $root 'src/Stratus.Sift.Core'
$source = Join-Path $core 'Defaults/Data'
$editor = Join-Path $root 'docs/rule-editor.html'

$paths = [string[]] @(Get-ChildItem -LiteralPath $source -Recurse -File -Filter '*.json' |
    Where-Object { [IO.Path]::GetRelativePath($source, $_.FullName) -notmatch 'Ignored' } |
    Select-Object -ExpandProperty FullName)
[Array]::Sort($paths, [StringComparer]::Ordinal)
$files = [System.Collections.Generic.List[string]]::new()
foreach ($path in $paths) {
    $name = [IO.Path]::GetRelativePath($source, $path).Replace('\', '/')
    $text = [IO.File]::ReadAllText($path).Replace("`r`n", "`n").Replace("`r", "`n")
    $files.Add((ConvertTo-Json -Compress -EscapeHandling EscapeHtml -InputObject @($name, $text)))
}

function Read-StringConstants([string] $Path) {
    [regex]::Matches([IO.File]::ReadAllText($Path), 'public const string \w+\s*=\s*"([^"\\]+)";') |
        ForEach-Object { $_.Groups[1].Value }
}

function Read-ExtensionList([string] $Path, [string] $Declaration) {
    $list = [regex]::Match([IO.File]::ReadAllText($Path), $Declaration)
    if (!$list.Success) { throw "Could not locate the extension list in $Path." }
    [regex]::Matches($list.Groups['items'].Value, 'string\.Empty|"([^"]*)"') |
        ForEach-Object { $_.Groups[1].Value }
}

function Get-SortedExtensions([string[]] $Extensions) {
    $unique = [Collections.Generic.SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $unique.UnionWith($Extensions)
    @($unique)
}

$profileSource = Join-Path $core 'Validation/ContentExtensionProfiles.cs'
$documentList = '(?s)SupportedExtensions\s*\{\s*get;\s*\}\s*=\s*new\[\]\s*\{(?<items>[^}]*)\}\s*\.ToFrozenSet'
$sourceList = '(?s)\[SourceAndConfig\]\s*=\s*new HashSet<string>\([^)]*\)\s*\{(?<items>[^}]*)\}\s*\.Concat\(ContentExtractor\.SupportedExtensions\)'
$documentExtensions = @(Read-ExtensionList (Join-Path $core 'Scanner/Services/ContentExtractor.cs') $documentList)
$sourceExtensions = @(Read-ExtensionList $profileSource $sourceList)
$profileExtensions = [ordered] @{
    SourceAndConfig = @(Get-SortedExtensions ($sourceExtensions + $documentExtensions))
    Documents = @(Get-SortedExtensions $documentExtensions)
}
$profiles = @(Read-StringConstants $profileSource)
if ($profiles.Count -ne $profileExtensions.Count -or @($profiles | Where-Object { !$profileExtensions.Contains($_) }).Count) {
    throw 'The rule editor does not have an extension list for every Sift profile.'
}

$metadata = ConvertTo-Json -Compress -EscapeHandling EscapeHtml -InputObject ([ordered] @{
    validators = @(Read-StringConstants (Join-Path $core 'Validation/ClassifierValidatorCatalog.cs'))
    profiles = $profiles
    profileExtensions = $profileExtensions
})
$payload = "{`n  `"files`": [`n    " + ($files -join ",`n    ") + "`n  ],`n  " + $metadata.Substring(1, $metadata.Length - 2) + "`n}"

$html = [IO.File]::ReadAllText($editor)
$marker = [regex]::Match($html, '(?s)(<!-- BEGIN SIFT DEFAULTS -->\s*<script type="application/json" id="bundled-data">).*?(</script>\s*<!-- END SIFT DEFAULTS -->)')
if (!$marker.Success) { throw 'The rule editor has no bundled rules marker.' }
$updated = $html.Substring(0, $marker.Index) + $marker.Groups[1].Value + $payload + $marker.Groups[2].Value +
    $html.Substring($marker.Index + $marker.Length)
if ($Check -and $updated -cne $html) { throw 'Bundled rule editor data is out of date. Run eng/Update-RuleEditorDefaults.ps1.' }
if (!$Check -and $updated -cne $html) { [IO.File]::WriteAllText($editor, $updated) }
Write-Host "Rule editor catalogue verified ($($files.Count) files)."
