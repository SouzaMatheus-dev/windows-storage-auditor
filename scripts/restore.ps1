#Requires -Version 5.1
<#
  Restauracao a partir do arquivo.
  Padrao: simulacao. Nao substitui arquivos existentes sem aprovacao explicita.
#>
[CmdletBinding()]
param(
    [switch]$Execute,
    [switch]$AllowOverwrite,
    [string]$ManifestPath,
    [string]$OutputRoot
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $OutputRoot) { $OutputRoot = Split-Path -Parent $PSScriptRoot }
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)

function Assert-UnderOutput([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = $OutputRoot.TrimEnd('\') + '\'
    if (-not $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Recusa de gravacao fora da pasta da auditoria: $full"
    }
}
function Write-RestoreLog([string]$Message) {
    $log = Join-Path $OutputRoot 'logs\restore.log'
    Assert-UnderOutput $log
    $line = '{0} {1}' -f (Get-Date).ToString('o'), $Message
    Write-Output $line
    [IO.File]::AppendAllText($log, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding $true))
}

if (-not $ManifestPath) { $ManifestPath = Join-Path $OutputRoot 'manifests\restore-manifest.json' }
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    Write-RestoreLog "Manifesto ausente: $ManifestPath"
    exit 2
}
$manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$files = @($manifest.files)
Write-RestoreLog ("Simulacao de restauracao. Execute={0}. Arquivos={1}." -f [bool]$Execute, $files.Count)
if (-not $Execute) {
    foreach ($file in $files) {
        if ($file.path) { Write-RestoreLog ("DRY-RUN restauraria {0}" -f $file.path) }
    }
    Write-RestoreLog 'Nenhum arquivo foi restaurado ou apagado.'
    exit 0
}

$approval = $manifest.approval
$statement = ''
if ($approval -and $approval.statement) { $statement = [string]$approval.statement }
if (-not ($approval -and [string]$approval.status -eq 'approved' -and $statement -eq 'APROVO A RESTAURACAO DO MANIFESTO' -and $approval.approvedAt)) {
    Write-RestoreLog 'Restauracao recusada. Aprovacao explicita ausente.'
    exit 2
}
if ($AllowOverwrite -and $statement -ne 'APROVO A RESTAURACAO DO MANIFESTO E A SUBSTITUICAO DO ORIGINAL') {
    Write-RestoreLog 'Substituicao recusada. A frase de sobrescrita nao confere.'
    exit 2
}
if ([string]::IsNullOrWhiteSpace([string]$manifest.destination)) {
    Write-RestoreLog 'Restauracao recusada. O manifesto nao informa a pasta arquivada.'
    exit 2
}

$destinationRoot = [IO.Path]::GetFullPath([string]$manifest.destination)
foreach ($file in $files) {
    $relative = ([string]$file.relativePath).Replace('/', '\')
    $archived = Join-Path $destinationRoot $relative
    $original = [string]$file.path
    if (-not (Test-Path -LiteralPath $archived)) {
        Write-RestoreLog "Restauracao recusada. Arquivo arquivado ausente: $archived"
        exit 2
    }
    $archivedHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archived).Hash.ToLowerInvariant()
    if ($archivedHash -ne [string]$file.sha256) {
        Write-RestoreLog "Restauracao recusada. Hash do arquivo arquivado nao confere: $archived"
        exit 2
    }
    if ((Test-Path -LiteralPath $original) -and -not $AllowOverwrite) {
        Write-RestoreLog "Restauracao recusada. O original ainda existe e nao sera sobrescrito: $original"
        exit 2
    }
}

foreach ($file in $files) {
    $relative = ([string]$file.relativePath).Replace('/', '\')
    $archived = Join-Path $destinationRoot $relative
    $original = [string]$file.path
    $parent = Split-Path -Path $original -Parent
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::Copy($archived, $original, [bool]$AllowOverwrite)
    $back = (Get-FileHash -Algorithm SHA256 -LiteralPath $original).Hash.ToLowerInvariant()
    if ($back -ne [string]$file.sha256) {
        Write-RestoreLog "Inconsistencia apos restaurar $original. O arquivo arquivado foi preservado."
        exit 3
    }
    Write-RestoreLog "RESTAURADO $archived -> $original"
}
Write-RestoreLog 'Restauracao concluida. A copia arquivada nao foi removida.'
exit 0
