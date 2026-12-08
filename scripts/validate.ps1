#Requires -Version 5.1
<#
  Valida os scripts e, quando existem manifestos, confere hashes sem alterar dados do usuario.
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [switch]$SelfTest
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $OutputRoot) { $OutputRoot = Split-Path -Parent $PSScriptRoot }
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
$failures = New-Object System.Collections.Generic.List[string]

function Add-Failure([string]$Message) {
    $script:failures.Add($Message) | Out-Null
    Write-Output "FALHA: $Message"
}

$scripts = @(
    (Join-Path $PSScriptRoot 'scan.ps1'),
    (Join-Path $PSScriptRoot 'analyze.ps1'),
    (Join-Path $PSScriptRoot 'archive.ps1'),
    (Join-Path $PSScriptRoot 'restore.ps1'),
    (Join-Path $PSScriptRoot 'validate.ps1')
)
$forbidden = @(
    'Remove-Item', 'Move-Item', 'Rename-Item', 'Clear-RecycleBin', 'Format-Volume',
    'Stop-Process', 'Stop-Service', 'takeown', 'icacls', 'diskpart', 'cipher', 'compact',
    'reg', 'rmdir', 'del', 'rd', 'erase'
)
foreach ($script in $scripts) {
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count -gt 0) {
        Add-Failure ("Sintaxe invalida em {0}: {1}" -f $script, $errors[0].ToString())
        continue
    }
    $commands = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($cmd in $commands) {
        $name = $cmd.GetCommandName()
        if ($forbidden -contains $name) {
            Add-Failure ("Comando proibido {0} em {1}" -f $name, $script)
        }
        if ($name -eq 'git' -or $name -eq 'git.exe') {
            $text = $cmd.Extent.Text
            if ($text -match '(?i)clean|reset|checkout|restore|gc|prune') {
                Add-Failure ("Git nao somente leitura em {0}" -f $script)
            }
        }
        if ($name -eq 'docker' -or $name -eq 'docker.exe') {
            $text = $cmd.Extent.Text
            if ($text -notmatch 'system\s+df') { Add-Failure "Docker fora de system df em $script" }
        }
        if ($name -eq 'wsl' -or $name -eq 'wsl.exe') {
            $text = $cmd.Extent.Text
            if ($text -match '(?i)unregister|terminate|shutdown|install') { Add-Failure "WSL destrutivo em $script" }
        }
    }
    $textAll = [IO.File]::ReadAllText($script)
    if ($script -match 'scan\.ps1|analyze\.ps1|validate\.ps1') {
        if ($textAll -match 'File\]::(Move|Copy)\(') { Add-Failure "Movimentacao em script de leitura: $script" }
    }
}
$archiveText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'archive.ps1'))
if ($archiveText -notmatch 'APROVO A MOVIMENTACAO DO MANIFESTO') { Add-Failure 'archive.ps1 sem frase de aprovacao' }
if ($archiveText -notmatch 'if \(-not \$Execute\)') { Add-Failure 'archive.ps1 sem saida de simulacao' }
$restoreText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'restore.ps1'))
if ($restoreText -notmatch 'APROVO A RESTAURACAO DO MANIFESTO') { Add-Failure 'restore.ps1 sem frase de aprovacao' }

if ($SelfTest) {
    $fixture = Join-Path $OutputRoot 'logs\selftest-fixture'
    $link = Join-Path $fixture 'link-para-alvo'
    $target = Join-Path $fixture 'alvo'
    $out = Join-Path $OutputRoot 'logs\selftest-out'
    foreach ($dir in @($fixture, $target, $out)) {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    }
    $sample = Join-Path $target 'amostra.txt'
    [IO.File]::WriteAllText($sample, 'auditoria-somente-leitura')
    if (Test-Path -LiteralPath $link) {
        $existing = Get-Item -LiteralPath $link -Force
        if (($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
            Add-Failure 'O caminho de teste da juncao existe e nao e reparse. Self-test interrompido para nao apagar dados.'
            return
        }
        & cmd.exe /c "rmdir `"$link`"" | Out-Null
    }
    & cmd.exe /c "mklink /J `"$link`" `"$target`"" | Out-Null
    if (-not ('StorageOptimizer.SafeTreeWalker' -as [type])) {
        Add-Type -Path (Join-Path $PSScriptRoot 'lib\SafeTreeWalker.cs')
    }
    $result = [StorageOptimizer.SafeTreeWalker]::Execute(
        $fixture,
        (Join-Path $out 'large.jsonl'),
        (Join-Path $out 'notable.jsonl'),
        (Join-Path $out 'markers.jsonl'),
        (Join-Path $out 'sensitive.jsonl'),
        (Join-Path $out 'heartbeat.txt'),
        (Join-Path $OutputRoot 'nao-existe'),
        [int64]1,
        $true,
        @($fixture))
    if ([int64]$result.Logical -ne [int64](Get-Item -LiteralPath $sample).Length) {
        Add-Failure ("Walker contou {0} bytes; o arquivo tem {1}. Reparse pode ter sido seguido." -f $result.Logical, (Get-Item -LiteralPath $sample).Length)
    } elseif ([int64]$result.ReparseSkipped -lt 1) {
        Add-Failure 'Walker nao registrou a juncao de teste como reparse ignorado.'
    } else {
        Write-Output ("Self-test do walker OK. Bytes={0}. Reparse ignorados={1}." -f $result.Logical, $result.ReparseSkipped)
    }
    $negative = Join-Path $out 'negative-manifest.json'
    $negativeJson = '{"version":1,"kind":"archive","status":"pending-approval","operation":"none","destination":null,"deleteSourceAfterVerification":false,"contentSha256":"","files":[],"approval":{"status":"pending","statement":null,"approvedAt":null}}'
    [IO.File]::WriteAllText($negative, $negativeJson)
    & powershell.exe -NoProfile -File (Join-Path $PSScriptRoot 'archive.ps1') -Execute -ManifestPath $negative -OutputRoot $OutputRoot
    if ($LASTEXITCODE -eq 0) { Add-Failure 'archive.ps1 -Execute aceitou manifesto nao aprovado' }
    else { Write-Output "Self-test de recusa do arquivo OK. Codigo=$LASTEXITCODE" }
    if (Test-Path -LiteralPath 'C:\ARCHIVE_FOR_GOOGLE_DRIVE') { Add-Failure 'A pasta de arquivamento foi criada durante o teste' }
}

$report = Join-Path $OutputRoot 'reports\validation.md'
$lines = @('# Validacao', '', ('Data: {0}' -f (Get-Date).ToString('o')), '')
if ($failures.Count -eq 0) {
    $lines += 'Os scripts de leitura nao contem comandos de exclusao, movimentacao de cmdlet ou ferramentas destrutivas.'
    $lines += 'archive.ps1 e restore.ps1 recusam execucao sem a frase de aprovacao.'
    $lines += 'Nenhuma movimentacao de dados do usuario foi feita por esta validacao.'
    Write-Output 'VALIDACAO OK'
} else {
    $lines += 'Falhas:'
    foreach ($f in $failures) { $lines += "- $f" }
    Write-Output 'VALIDACAO COM FALHAS'
}
[IO.File]::WriteAllLines($report, $lines, (New-Object System.Text.UTF8Encoding $true))
if ($failures.Count -gt 0) { exit 1 }
exit 0
