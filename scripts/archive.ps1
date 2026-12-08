#Requires -Version 5.1
<#
  Movimentacao para ARCHIVE_FOR_GOOGLE_DRIVE.
  Padrao: simulacao. Nao altera arquivos do usuario sem -Execute e manifesto aprovado.
  Esta versao recusa a execucao enquanto a aprovacao nao estiver completa.
#>
[CmdletBinding()]
param(
    [switch]$Execute,
    [switch]$AllowDeleteSource,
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
function Write-ArchiveLog([string]$Message) {
    $log = Join-Path $OutputRoot 'logs\archive.log'
    Assert-UnderOutput $log
    $line = '{0} {1}' -f (Get-Date).ToString('o'), $Message
    Write-Output $line
    [IO.File]::AppendAllText($log, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding $true))
}
function Test-Protected([string]$Path) {
    foreach ($prefix in @(
        'C:\Windows', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData',
        'C:\System Volume Information', 'C:\Recovery')) {
        $p = $Path.TrimEnd('\')
        $x = $prefix.TrimEnd('\')
        if ($p.Equals($x, [System.StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($x + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    if ($Path -match '(?i)\\(AppData|\.git|\.svn|\.ssh|\.aws|\.azure|\.kube|\.cursor|\.gemini|OpenVPN)(\\|$)') { return $true }
    if ($Path -match '(?i)\.(mdf|ldf|ndf|pfx|p12|pem|key|kdbx|vhdx|vhd)$') { return $true }
    return $false
}

if (-not $ManifestPath) { $ManifestPath = Join-Path $OutputRoot 'manifests\archive-manifest.json' }
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    Write-ArchiveLog "Manifesto ausente: $ManifestPath"
    exit 2
}
$manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$files = @($manifest.files)
Write-ArchiveLog ("Simulacao. Execute={0}. Arquivos no manifesto={1}. Status={2}." -f [bool]$Execute, $files.Count, $manifest.status)

if (-not $Execute) {
    foreach ($file in $files) {
        if (-not $file.path) { continue }
        $exists = Test-Path -LiteralPath ([string]$file.path)
        Write-ArchiveLog ("DRY-RUN preservaria origem. existe={0} caminho={1}" -f $exists, $file.path)
    }
    Write-ArchiveLog 'Nenhum arquivo foi copiado, movido ou apagado.'
    exit 0
}

$approval = $manifest.approval
$statement = ''
if ($approval -and $approval.statement) { $statement = [string]$approval.statement }
$approved = ($approval -and [string]$approval.status -eq 'approved' -and $statement -eq 'APROVO A MOVIMENTACAO DO MANIFESTO' -and $approval.approvedAt)
if (-not $approved) {
    Write-ArchiveLog 'Execucao recusada. O manifesto nao contem aprovacao explicita.'
    exit 2
}
if ([string]$manifest.operation -eq 'none' -or [string]::IsNullOrWhiteSpace([string]$manifest.destination)) {
    Write-ArchiveLog 'Execucao recusada. Operacao ou destino ainda nao definidos.'
    exit 2
}
if ([string]$manifest.deleteSourceAfterVerification -eq 'True' -and -not $AllowDeleteSource) {
    Write-ArchiveLog 'Execucao recusada. Remocao da origem exige -AllowDeleteSource e aprovacao separada.'
    exit 2
}
$deleteStatement = 'APROVO A REMOCAO DA ORIGEM APOS VALIDACAO'
if ($AllowDeleteSource -and $statement -notlike ('*' + $deleteStatement + '*')) {
    Write-ArchiveLog 'Execucao recusada. A remocao da origem exige a frase de aprovacao propria.'
    exit 2
}

$canon = @($files | Sort-Object path | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.path, $_.logical, $_.writeUtc, $_.sha256 }) -join "`n"
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canon)))).Replace('-', '').ToLowerInvariant() }
finally { $sha.Dispose() }
if ($hash -ne [string]$manifest.contentSha256) {
    Write-ArchiveLog 'Execucao recusada. O hash do conjunto nao confere com o manifesto aprovado.'
    exit 2
}

$destinationRoot = [IO.Path]::GetFullPath([string]$manifest.destination)
foreach ($file in $files) {
    $source = [string]$file.path
    if (Test-Protected $source) {
        Write-ArchiveLog "Execucao recusada. Caminho protegido no manifesto: $source"
        exit 2
    }
    if (-not (Test-Path -LiteralPath $source)) {
        Write-ArchiveLog "Execucao recusada. Arquivo ausente: $source"
        exit 2
    }
    $info = Get-Item -LiteralPath $source
    if ([int64]$info.Length -ne [int64]$file.logical) {
        Write-ArchiveLog "Execucao recusada. Tamanho mudou desde a auditoria: $source"
        exit 2
    }
    $currentHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
    if ($currentHash -ne [string]$file.sha256) {
        Write-ArchiveLog "Execucao recusada. SHA-256 mudou desde a auditoria: $source"
        exit 2
    }
    try {
        $probe = [IO.File]::Open($source, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        $probe.Dispose()
    } catch {
        Write-ArchiveLog "Execucao recusada. Arquivo em uso: $source"
        exit 2
    }
    $relative = ([string]$file.relativePath).Replace('/', '\')
    $target = Join-Path $destinationRoot $relative
    if (Test-Path -LiteralPath $target) {
        Write-ArchiveLog "Execucao recusada. Destino ja existe e nao sera sobrescrito: $target"
        exit 2
    }
}

Write-ArchiveLog 'Pre-validacao concluida. Iniciando operacao aprovada.'
$sameVolume = $destinationRoot.Substring(0, 1).Equals(([string]$files[0].path).Substring(0, 1), [System.StringComparison]::OrdinalIgnoreCase)
if ([string]$manifest.operation -eq 'move-same-volume' -and -not $sameVolume) {
    Write-ArchiveLog 'Execucao recusada. Movimentacao direta entre volumes nao e permitida.'
    exit 2
}

foreach ($file in $files) {
    $source = [string]$file.path
    $relative = ([string]$file.relativePath).Replace('/', '\')
    $target = Join-Path $destinationRoot $relative
    $parent = Split-Path -Path $target -Parent
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    if ([string]$manifest.operation -eq 'move-same-volume') {
        [IO.File]::Move($source, $target)
        $after = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
        if ($after -ne [string]$file.sha256) {
            Write-ArchiveLog "Inconsistencia apos mover. O arquivo permanece no destino e a origem nao sera recriada automaticamente: $target"
            exit 3
        }
        Write-ArchiveLog "MOVIDO $source -> $target"
    } else {
        [IO.File]::Copy($source, $target, $false)
        $after = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
        if ($after -ne [string]$file.sha256) {
            if (Test-Path -LiteralPath $target) { [IO.File]::Delete($target) }
            Write-ArchiveLog "Copia inconsistente removida. Origem preservada: $source"
            exit 3
        }
        Write-ArchiveLog "COPIADO $source -> $target"
        if ($AllowDeleteSource) {
            Write-ArchiveLog 'Remocao da origem nao foi executada. Ela exige um manifesto de remocao posterior, depois da confirmacao no Google Drive.'
        }
    }
}
Write-ArchiveLog 'Operacao aprovada concluida. A pasta local so pode ser apagada numa aprovacao independente, apos o upload.'
exit 0
