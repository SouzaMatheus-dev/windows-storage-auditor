#Requires -Version 5.1
<#
  Classificacao deterministica da auditoria.
  Somente leitura sobre os arquivos do usuario. Grava relatorios dentro de storage-optimizer.
  Nao move, nao apaga e nao compacta dados do usuario.
#>
[CmdletBinding()]
param([string]$OutputRoot)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$nl = [Environment]::NewLine
if (-not $OutputRoot) { $OutputRoot = Split-Path -Parent $PSScriptRoot }
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)

function Assert-UnderOutput([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = $OutputRoot.TrimEnd('\') + '\'
    if (-not $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Recusa de gravacao fora da pasta da auditoria: $full"
    }
}
function ConvertTo-JsonSafe($Object, [int]$Depth = 6) {
    if ($null -eq $Object) { return 'null' }
    if ($Object -is [System.Collections.IList]) {
        $list = @($Object)
        if ($list.Count -eq 0) { return '[]' }
        if ($list.Count -eq 1) { return '[' + (ConvertTo-JsonSafe $list[0] $Depth) + ']' }
        return ($list | ConvertTo-Json -Depth $Depth)
    }
    return ($Object | ConvertTo-Json -Depth $Depth)
}
function Write-JsonFile([string]$Path, $Object) {
    Assert-UnderOutput $Path
    [IO.File]::WriteAllText($Path, (ConvertTo-JsonSafe $Object 8), (New-Object System.Text.UTF8Encoding $true))
}
function Write-Log([string]$Message) {
    $line = '{0} {1}' -f (Get-Date).ToString('s'), $Message
    Write-Output $line
    $log = Join-Path $OutputRoot 'logs\analyze.log'
    Assert-UnderOutput $log
    [IO.File]::AppendAllText($log, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding $true))
}
function Format-Bytes([int64]$Bytes) {
    if ($Bytes -ge 1TB) { return ('{0:N2} TB' -f ($Bytes / 1TB)) }
    if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N2} KB' -f ($Bytes / 1KB)) }
    return "$Bytes B"
}
function Read-Jsonl([string]$Path) {
    $rows = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $Path)) { return $rows }
    foreach ($line in [IO.File]::ReadLines($Path)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $rows.Add(($line | ConvertFrom-Json)) | Out-Null } catch { }
    }
    return $rows
}
function Read-JsonList([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $parsed = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $parsed) { return @() }
    return @($parsed)
}
function Age-Name([int]$Band) {
    switch ($Band) {
        0 { 'ate-30-dias' }
        1 { '30-90-dias' }
        2 { '90-180-dias' }
        3 { '180-365-dias' }
        4 { '1-2-anos' }
        default { 'acima-2-anos' }
    }
}

if (-not ('StorageOptimizer.FileIdentity' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace StorageOptimizer {
  public static class FileIdentity {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(IntPtr h, out ByHandle info);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr h);
    [StructLayout(LayoutKind.Sequential)]
    struct ByHandle {
      public uint FileAttributes;
      public uint CreationTimeLow;
      public uint CreationTimeHigh;
      public uint LastAccessTimeLow;
      public uint LastAccessTimeHigh;
      public uint LastWriteTimeLow;
      public uint LastWriteTimeHigh;
      public uint VolumeSerialNumber;
      public uint FileSizeHigh;
      public uint FileSizeLow;
      public uint NumberOfLinks;
      public uint FileIndexHigh;
      public uint FileIndexLow;
    }
    public static string GetId(string path) {
      IntPtr h = CreateFileW(path, 0x80, 7, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero);
      if (h.ToInt64() == -1) return null;
      try {
        ByHandle info;
        if (!GetFileInformationByHandle(h, out info)) return null;
        return info.VolumeSerialNumber.ToString("X8") + "-" + info.FileIndexHigh.ToString("X8") + info.FileIndexLow.ToString("X8") + "-n" + info.NumberOfLinks.ToString();
      } finally { CloseHandle(h); }
    }
  }
}
"@
}

$scanDir = Join-Path $OutputRoot 'state\scan'
$rootsDir = Join-Path $scanDir 'roots'
if (-not (Test-Path -LiteralPath (Join-Path $scanDir 'environment.json'))) {
    throw 'Diagnostico ausente. Execute scripts\scan.ps1 antes da analise.'
}

Write-Log 'Carregando inventarios'
$environment = Get-Content -LiteralPath (Join-Path $scanDir 'environment.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$roots = @(Read-JsonList (Join-Path $scanDir 'roots-index.json'))
$rootFiles = @(Read-JsonList (Join-Path $scanDir 'root-files.json'))
$repos = @(Read-JsonList (Join-Path $scanDir 'repositories.json'))
$limitations = @(Read-JsonList (Join-Path $scanDir 'limitations.json'))

$large = New-Object System.Collections.Generic.List[object]
$notable = New-Object System.Collections.Generic.List[object]
$markers = New-Object System.Collections.Generic.List[object]
$sensitive = New-Object System.Collections.Generic.List[object]
Get-ChildItem -LiteralPath $rootsDir -Filter '*.large.jsonl' -ErrorAction SilentlyContinue | ForEach-Object { foreach ($r in (Read-Jsonl $_.FullName)) { $large.Add($r) } }
Get-ChildItem -LiteralPath $rootsDir -Filter '*.notable.jsonl' -ErrorAction SilentlyContinue | ForEach-Object { foreach ($r in (Read-Jsonl $_.FullName)) { $notable.Add($r) } }
Get-ChildItem -LiteralPath $rootsDir -Filter '*.markers.jsonl' -ErrorAction SilentlyContinue | ForEach-Object { foreach ($r in (Read-Jsonl $_.FullName)) { $markers.Add($r) } }
Get-ChildItem -LiteralPath $rootsDir -Filter '*.sensitive.jsonl' -ErrorAction SilentlyContinue | ForEach-Object { foreach ($r in (Read-Jsonl $_.FullName)) { $sensitive.Add($r) } }
Write-Log ("Arquivos grandes={0} diretorios notaveis={1} marcadores={2} sensiveis={3}" -f $large.Count, $notable.Count, $markers.Count, $sensitive.Count)

$lockParents = @{}
$projParents = @{}
foreach ($m in $markers) {
    if (-not $m.path) { continue }
    $parent = (Split-Path -Path ([string]$m.path) -Parent)
    if (-not $parent) { continue }
    $key = $parent.TrimEnd('\').ToLowerInvariant()
    if ([string]$m.marker -eq 'js-lock') { $lockParents[$key] = $true }
    if ([string]$m.marker -in @('proj', 'sln', 'package.json', 'js-lock')) { $projParents[$key] = $true }
}

function Test-Prefix([string]$Path, [string]$Prefix) {
    if ([string]::IsNullOrWhiteSpace($Path) -or [string]::IsNullOrWhiteSpace($Prefix)) { return $false }
    $p = $Path.TrimEnd('\')
    $x = $Prefix.TrimEnd('\')
    return $p.Equals($x, [System.StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($x + '\', [System.StringComparison]::OrdinalIgnoreCase)
}
function Test-Segment([string]$Path, [string]$Segment) {
    return $Path -match ('(?i)(^|[\\/])' + [regex]::Escape($Segment) + '([\\/]|$)')
}
function Test-ProtectedArea([string]$Path) {
    foreach ($prefix in @(
        'C:\Windows', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData',
        'C:\System Volume Information', 'C:\Recovery', 'C:\$SysReset', 'C:\Config.Msi')) {
        if (Test-Prefix $Path $prefix) { return $true }
    }
    if ($Path -match '(?i)\\AppData\\') { return $true }
    foreach ($seg in @('.git', '.svn', '.ssh', '.aws', '.azure', '.kube', '.cursor', '.gemini', '.opencode', '.docker', '.azure-devops', 'OpenVPN')) {
        if (Test-Segment $Path $seg) { return $true }
    }
    return $false
}
function Test-SecretName([string]$Path) {
    $name = [IO.Path]::GetFileName($Path)
    if ($name -match '(?i)^(\.env($|\.)|id_rsa$|id_ed25519$|id_ecdsa$|credentials\.json$|secrets\.json$|\.npmrc$|\.git-credentials$)') { return $true }
    if ($name -match '(?i)\.(pfx|p12|kdbx|ppk|pem|key)$') { return $true }
    return $false
}
function Test-Corporate([string]$Path) {
    return $Path -match '(?i)(^|[\\/._ -])(confidencial|proposta)([\\/._ -]|$)'
}
function Test-DevInstaller([string]$Name) {
    return $Name -match '(?i)(visual.?studio|vs_enterprise|vs_community|vs_professional|dotnet-sdk|dotnet-runtime|sql.?server|oracle|docker.?desktop|node-v|python-|jdk-|android-studio|wsl|ubuntu)'
}
function Test-Meeting([string]$Name) {
    return $Name -match '(?i)(zoom|teams|meet|grava|reuniao|reuni|webinar|webex)'
}

$r4HighPrefixes = New-Object System.Collections.Generic.List[object]
$r4Review = New-Object System.Collections.Generic.List[object]
$seenDir = @{}
$specialKinds = @('nuget', 'node_modules', 'cache', 'build-output', 'test-results', 'git', 'svn', 'vs')
foreach ($d in $notable) {
    $path = [string]$d.path
    if ([string]::IsNullOrWhiteSpace($path)) { continue }
    $key = $path.ToLowerInvariant()
    if ($seenDir.ContainsKey($key)) {
        $previousKind = [string]$seenDir[$key].kind
        $newKind = [string]$d.kind
        if ($specialKinds -contains $previousKind) { continue }
        if ($specialKinds -notcontains $newKind) { continue }
    }
    $seenDir[$key] = $d
}
foreach ($d in $seenDir.Values) {
    $path = [string]$d.path
    $kind = [string]$d.kind
    $parentKey = ''
    $parent = Split-Path -Path $path -Parent
    if ($parent) { $parentKey = $parent.TrimEnd('\').ToLowerInvariant() }
    $logical = [int64]$d.logical
    $row = [ordered]@{
        path = $path
        kind = $kind
        logical = $logical
        allocated = [int64]$d.allocated
        files = [int64]$d.files
        maxWriteUtc = [string]$d.maxWriteUtc
        reason = [string]$d.reason
        risk = 'R5'
        confidence = 'baixa'
        action = 'preservar'
        justification = 'Evidencia insuficiente.'
    }
    if ($kind -eq 'nuget' -or $path -match '(?i)\\\.nuget\\packages($|\\)') {
        $row.risk = 'R4'
        $row.confidence = 'alta'
        $row.action = 'limpeza oficial mediante aprovacao'
        $row.justification = 'Cache global do NuGet. Regeneravel com dotnet restore ou nuget restore, desde que haja acesso aos feeds. Nao arquivar. Nao apagar sem aprovacao.'
        $row.official = 'dotnet nuget locals global-packages --clear'
        $r4HighPrefixes.Add($row) | Out-Null
    } elseif ($kind -eq 'node_modules' -or [IO.Path]::GetFileName($path) -eq 'node_modules') {
        if ($lockParents.ContainsKey($parentKey)) {
            $row.risk = 'R4'
            $row.confidence = 'alta'
            $row.action = 'limpeza mediante aprovacao'
            $row.justification = 'Dependencias Node com lockfile no diretorio pai. Regeneraveis com npm ci, pnpm install ou yarn. O codigo-fonte nao esta aqui. Nao arquivar.'
            $row.official = 'reinstalar a partir do lockfile no diretorio pai'
            $r4HighPrefixes.Add($row) | Out-Null
        } else {
            $row.risk = 'R2'
            $row.confidence = 'media'
            $row.action = 'revisao humana'
            $row.justification = 'node_modules sem lockfile identificado no diretorio pai. Pode ser regeneravel, mas a evidencia nao e suficiente para limpeza automatica.'
            $r4Review.Add($row) | Out-Null
        }
    } elseif ($path -match '(?i)\\AppData\\Local\\Temp($|\\)' -or ($kind -eq 'cache' -and [IO.Path]::GetFileName($path) -eq 'Temp')) {
        $row.risk = 'R2'
        $row.confidence = 'media'
        $row.action = 'revisao humana antes de limpeza oficial'
        $row.justification = 'Pasta temporaria do Windows. Em geral regeneravel, mas pode conter instalacao ou download em andamento. Nao entra no ganho conservador.'
        $row.official = 'Limpeza de Disco do Windows, categoria Arquivos temporarios'
        $r4Review.Add($row) | Out-Null
    } elseif ($path -match '(?i)\\npm-cache($|\\)' -or $path -match '(?i)\\pnpm\\store($|\\)' -or $path -match '(?i)\\\.pnpm-store($|\\)') {
        $row.risk = 'R4'
        $row.confidence = 'alta'
        $row.action = 'limpeza oficial mediante aprovacao'
        $row.justification = 'Cache de gerenciador de pacotes JavaScript. Regeneravel. Nao arquivar.'
        $row.official = 'npm cache clean --force ou pnpm store prune'
        $r4HighPrefixes.Add($row) | Out-Null
    } elseif ($kind -eq 'build-output') {
        if ($projParents.ContainsKey($parentKey)) {
            $row.risk = 'R2'
            $row.confidence = 'media'
            $row.action = 'revisao humana'
            $row.justification = 'Diretorio bin ou obj com projeto no mesmo pai. Costuma ser regeneravel por build, mas pode conter saida publicada. Nao contabilizado como ganho conservador.'
        } else {
            $row.risk = 'R5'
            $row.confidence = 'baixa'
            $row.action = 'preservar'
            $row.justification = 'Pasta chamada bin ou obj sem projeto identificado no mesmo diretorio.'
        }
        $r4Review.Add($row) | Out-Null
    } elseif ($kind -eq 'test-results') {
        $row.risk = 'R2'
        $row.confidence = 'media'
        $row.action = 'revisao humana'
        $row.justification = 'Resultado de teste. Provavelmente regeneravel, mas pode ser evidencia de uma execucao que ainda interessa.'
        $r4Review.Add($row) | Out-Null
    } elseif ($kind -in @('git', 'svn', 'vs')) {
        $row.risk = 'R0'
        $row.confidence = 'alta'
        $row.action = 'preservar'
        $row.justification = 'Metadado de repositorio ou estado do Visual Studio. Nao mover.'
    }
}

function Select-Outermost($Rows) {
    $sorted = @($Rows | Sort-Object { ([string]$_.path).Length })
    $kept = @()
    foreach ($row in $sorted) {
        $inside = $false
        foreach ($k in $kept) {
            if (Test-Prefix ([string]$row.path) ([string]$k.path) -and -not ([string]$row.path).Equals([string]$k.path, [System.StringComparison]::OrdinalIgnoreCase)) {
                $inside = $true
                break
            }
        }
        if (-not $inside) { $kept += $row }
    }
    return $kept
}
$r4High = @(Select-Outermost $r4HighPrefixes)
$r4HighBytes = [int64]0
foreach ($row in $r4High) { $r4HighBytes += [int64]$row.logical }

function Find-Repo([string]$Path) {
    $best = $null
    foreach ($repo in $repos) {
        if (-not $repo.path) { continue }
        if (Test-Prefix $Path ([string]$repo.path)) {
            if ($null -eq $best -or ([string]$repo.path).Length -gt ([string]$best.path).Length) { $best = $repo }
        }
    }
    return $best
}
function Test-GitTracked([string]$Path) {
    $repo = Find-Repo $Path
    if ($null -eq $repo -or [string]$repo.kind -ne 'git-repo') { return $false }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & git.exe --no-optional-locks -C ([string]$repo.path) ls-files --error-unmatch -- $Path 2>&1
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        $ErrorActionPreference = $prev
    }
}

$dedupedFiles = @{}
foreach ($f in $large) {
    $dedupeKey = ([string]$f.path).ToLowerInvariant()
    if ($dedupeKey -and -not $dedupedFiles.ContainsKey($dedupeKey)) { $dedupedFiles[$dedupeKey] = $f }
}
$classified = New-Object System.Collections.Generic.List[object]
foreach ($f in $dedupedFiles.Values) {
    $path = [string]$f.path
    if ([string]::IsNullOrWhiteSpace($path)) { continue }
    $name = [string]$f.name
    $ext = [string]$f.ext
    $logical = [int64]$f.logical
    $allocated = [int64]$f.allocated
    if ($allocated -lt 0) { $allocated = $logical }
    $band = [int]$f.ageBand
    $cloud = [bool]$f.cloud
    $underR4 = $false
    foreach ($prefix in $r4High) {
        if (Test-Prefix $path ([string]$prefix.path)) { $underR4 = $true; break }
    }
    $risk = 'R5'
    $confidence = 'baixa'
    $action = 'preservar'
    $category = 'indeterminado'
    $why = 'Nao ha evidencia suficiente para tratar o arquivo como abandonado ou descartavel.'
    $sync = $(if ($cloud) { 'placeholder-ou-offline' } else { 'local-ou-nao-identificado' })
    $project = ''
    $repo = Find-Repo $path
    if ($repo -and -not $repo.profileWorktree) { $project = [string]$repo.path }

    if ($cloud) {
        $risk = 'R3'; $confidence = 'alta'; $action = 'preservar'; $category = 'nuvem'
        $why = 'Atributo de arquivo sob demanda ou offline. Nao e candidato comum e pode disparar download se for lido ou movido.'
    } elseif (Test-SecretName $path) {
        $risk = 'R0'; $confidence = 'alta'; $action = 'preservar'; $category = 'segredo'
        $why = 'Nome compativel com credencial, chave, certificado ou segredo. O conteudo nao foi lido.'
    } elseif ($ext -in @('.mdf', '.ldf', '.ndf')) {
        $risk = 'R0'; $confidence = 'alta'; $action = 'preservar'; $category = 'banco'
        $why = 'Arquivo de banco de dados. Nao mover, nao colocar em Drive pessoal e nao tratar como arquivo solto.'
    } elseif (Test-ProtectedArea $path) {
        $risk = 'R0'; $confidence = 'alta'; $action = 'preservar'; $category = 'area-protegida'
        $why = 'Caminho em area protegida (sistema, instalacao, AppData, repositorio ou configuracao).'
    } elseif ($ext -in @('.vhdx', '.vhd', '.vmdk')) {
        $risk = 'R3'; $confidence = 'alta'; $action = 'plano de infraestrutura separado'; $category = 'disco-virtual'
        $why = 'Disco virtual. Nao mover manualmente. Otimizacao somente por ferramenta oficial do Docker, WSL ou Hyper-V, apos aprovacao.'
    } elseif ($underR4) {
        $risk = 'R4'; $confidence = 'alta'; $action = 'coberto pela limpeza do diretorio pai'; $category = 'cache'
        $why = 'Arquivo dentro de um cache ou node_modules ja contabilizado no diretorio. Nao somar de novo.'
    } elseif (Test-Corporate $path -or $ext -in @('.bak', '.bacpac', '.pst', '.ost', '.dmp') -or (Test-Meeting $name) -or ($ext -eq '.sql' -and $logical -ge 20MB)) {
        $risk = 'R3'; $confidence = 'alta'; $action = 'preservar'; $category = 'corporativo-ou-backup'
        $why = 'Sinal de material corporativo, backup, caixa de correio, despejo ou gravacao de reuniao. Nao enviar a um Drive pessoal nesta auditoria.'
    } elseif ($ext -in @('.zip', '.rar', '.7z', '.msi', '.exe', '.cab', '.msix') -and $band -ge 4 -and $logical -ge 50MB -and $path -match '(?i)\\(Downloads|tmp)(\\|$)' -and -not (Test-DevInstaller $name)) {
        $risk = 'R1'; $confidence = 'media'; $action = 'candidato ao arquivamento, sujeito a aprovacao'; $category = 'instalador-ou-arquivo'
        $why = 'Arquivo grande de instalador ou compactado em Downloads ou C:\tmp, com ultima modificacao ha mais de 1 ano. A data de acesso nao foi usada. Nao ha vinculo com projeto, segredo ou nome de SDK. A confianca e media: a aprovacao humana continua obrigatoria.'
    } elseif (Test-DevInstaller $name -or $ext -eq '.iso') {
        $risk = 'R2'; $confidence = 'media'; $action = 'revisao humana'; $category = 'midia-de-instalacao'
        $why = 'Imagem ou instalador que pode ser a midia necessaria para reinstalar SDK, banco, sistema ou ferramenta. Nao presumir que e descartavel.'
    } elseif ($band -ge 3 -and $logical -ge 50MB -and $path -match '(?i)\\(Downloads|Desktop|Documents|Videos|Pictures|Music|tmp)(\\|$)') {
        $risk = 'R2'; $confidence = 'media'; $action = 'revisao humana'; $category = 'pessoal-ou-historico'
        $why = 'Arquivo grande em pasta pessoal, com ultima modificacao antiga. Pode ter valor afetivo, profissional ou legal. Nao e candidato automatico.'
    } elseif ($band -ge 4 -and $logical -ge 100MB) {
        $risk = 'R2'; $confidence = 'baixa'; $action = 'revisao humana'; $category = 'arquivo-grande-antigo'
        $why = 'Arquivo grande e antigo fora das areas protegidas, sem contexto bastante para arquivar.'
    }

    $classified.Add([pscustomobject][ordered]@{
        path = $path; name = $name; ext = $ext; logical = $logical; allocated = $allocated
        createdUtc = [string]$f.createdUtc; writeUtc = [string]$f.writeUtc; accessUtc = [string]$f.accessUtc
        ageBand = (Age-Name $band); cloud = $cloud; compressed = [bool]$f.compressed; sparse = [bool]$f.sparse
        category = $category; project = $project; sync = $sync; risk = $risk; confidence = $confidence
        action = $action; justification = $why; locked = $false; gitTracked = $false; sha256 = $null
    }) | Out-Null
}

Write-Log 'Revendo candidatos R1 com Git, bloqueio e hash'
$finalR1 = New-Object System.Collections.Generic.List[object]
foreach ($row in $classified) {
    if ($row.risk -ne 'R1') { continue }
    if (Test-GitTracked $row.path) {
        $row.gitTracked = $true
        $row.risk = 'R3'
        $row.action = 'preservar'
        $row.confidence = 'alta'
        $row.justification = 'O arquivo e rastreado por um repositorio Git. Arquivar alteraria o worktree.'
        continue
    }
    try {
        $probe = [IO.File]::Open($row.path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        $probe.Dispose()
        $row.locked = $false
    } catch {
        $row.locked = $true
        $row.risk = 'R2'
        $row.action = 'revisao humana'
        $row.justification = 'O arquivo parece estar em uso por outro processo. Nao movimentar.'
        continue
    }
    try {
        $row.sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $row.path).Hash.ToLowerInvariant()
    } catch {
        $row.risk = 'R2'
        $row.action = 'revisao humana'
        $row.justification = 'Nao foi possivel calcular SHA-256. Sem hash, o arquivo nao entra no manifesto.'
        continue
    }
    $finalR1.Add($row) | Out-Null
}

Write-Log 'Procurando duplicatas por tamanho, amostra e SHA-256'
$userLarge = @($classified | Where-Object {
    $_.logical -ge 5MB -and -not $_.cloud -and $_.risk -ne 'R0' -and -not (Test-SecretName $_.path) -and
    -not (Test-Prefix $_.path 'C:\Windows') -and -not (Test-Prefix $_.path 'C:\Program Files') -and
    -not (Test-Prefix $_.path 'C:\Program Files (x86)') -and -not (Test-Prefix $_.path 'C:\ProgramData')
})
$groups = $userLarge | Group-Object logical | Where-Object { $_.Count -ge 2 -and [int64]$_.Name -ge 5MB }
$groupList = New-Object System.Collections.Generic.List[object]
foreach ($g in $groups) { $groupList.Add($g) | Out-Null }
Write-Log ("Arquivos para duplicata={0}; grupos={1}" -f $userLarge.Count, $groupList.Count)
$dupRows = New-Object System.Collections.Generic.List[object]
$hashBudget = [int64]0
$groupId = 0
foreach ($g in $groupList) {
    if ($groupId -ge 40 -or $hashBudget -ge 8GB) { break }
    $groupId++
    $partials = @{}
    foreach ($item in $g.Group) {
        $id = $null
        try { $id = [StorageOptimizer.FileIdentity]::GetId([string]$item.path) } catch { $id = $null }
        $partial = 'mesmo-tamanho-sem-hash-completo'
        if (-not $partials.ContainsKey($partial)) { $partials[$partial] = New-Object System.Collections.Generic.List[object] }
        $partials[$partial].Add([pscustomobject]@{ item = $item; id = $id; partial = $null; full = $null }) | Out-Null
    }
    $keyList = New-Object System.Collections.ArrayList
    foreach ($partialKey in $partials.Keys) { [void]$keyList.Add($partialKey) }
    foreach ($key in $keyList) {
        $members = $partials[$key]
        if ($null -eq $members -or $members.Count -lt 2) { continue }
        $ids = @($members | ForEach-Object { $_.id } | Where-Object { $_ } | Select-Object -Unique)
        $hardlink = ($ids.Count -eq 1 -and $members.Count -ge 2 -and $ids[0] -match '-n([2-9]|[1-9][0-9])$')
        $doFull = $false
        if ($doFull) {
            foreach ($m in $members) {
                try {
                    $m.full = (Get-FileHash -Algorithm SHA256 -LiteralPath ([string]$m.item.path)).Hash.ToLowerInvariant()
                    $hashBudget += [int64]$m.item.logical
                } catch { $m.full = $null }
            }
        }
        $fulls = @($members | ForEach-Object { $_.full } | Where-Object { $_ } | Select-Object -Unique)
        $confirmed = ($doFull -and $fulls.Count -eq 1)
        $original = $members | Sort-Object { if ([string]$_.item.path -match '(?i)\\Downloads\\|\\Temp\\|\\tmp\\') { 1 } else { 0 } }, { [string]$_.item.writeUtc }, { ([string]$_.item.path).Length } | Select-Object -First 1
        foreach ($m in $members) {
            $role = $(if ($m.item.path -eq $original.item.path) { 'possivel-original' } else { 'possivel-copia' })
            $note = 'Mesmo tamanho. O conteudo nao foi lido nesta execucao para evitar carga excessiva. Nao tratar como duplicata confirmada.'
            if ($hardlink) { $note = 'Mesmo FileIndex. Remover um dos nomes nao libera espaco.' }
            $dupRows.Add([pscustomobject][ordered]@{
                groupId = $groupId
                path = [string]$m.item.path
                logical = [int64]$m.item.logical
                allocated = [int64]$m.item.allocated
                sha256 = [string]$m.full
                partialSha256 = [string]$m.partial
                hardlink = [bool]$hardlink
                role = $role
                risk = [string]$m.item.risk
                recommendation = $(if ($confirmed -and $role -eq 'possivel-copia' -and $m.item.risk -eq 'R1') { 'copia confirmada ja coberta pelo candidato R1' } elseif ($confirmed -and $role -eq 'possivel-copia') { 'revisar antes de arquivar a copia' } else { 'preservar ate revisao' })
                confidence = $(if ($confirmed -or $hardlink) { 'alta' } else { 'baixa' })
                note = $note
            }) | Out-Null
        }
    }
}

function Export-Table([string]$Path, $Rows, [string[]]$Columns) {
    Assert-UnderOutput $Path
    $count = 0
    if ($null -eq $Rows) {
        $count = 0
    } elseif ($Rows -is [System.Array]) {
        $count = $Rows.Length
    } elseif ($Rows -is [System.Collections.ICollection]) {
        $count = $Rows.Count
    } else {
        $count = 1
    }
    if ($count -eq 0) {
        $blank = New-Object psobject
        foreach ($c in $Columns) { $blank | Add-Member -NotePropertyName $c -NotePropertyValue '' }
        $blank | Select-Object $Columns | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
        return
    }
    $Rows | Select-Object $Columns | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}

$report = Join-Path $OutputRoot 'reports'
Assert-UnderOutput $report
$disks = $environment.logicalDisks
if ($disks -is [System.Array]) { $volume = $disks[0] } else { $volume = $disks }
$sizeBytes = [int64]$volume.sizeBytes
$freeBytes = [int64]$volume.freeBytes
$usedBytes = [int64]$volume.usedBytes
$sumLogical = [int64]0
$sumAllocated = [int64]0
foreach ($r in $roots) { $sumLogical += [int64]$r.logical; $sumAllocated += [int64]$r.allocated }
foreach ($rf in $rootFiles) { if ($rf.logical) { $sumLogical += [int64]$rf.logical } }

$r1Bytes = [int64]0
$r1Allocated = [int64]0
foreach ($row in $finalR1) { $r1Bytes += [int64]$row.logical; $r1Allocated += [int64]$row.allocated }
$riskBytes = @{ R0 = [int64]0; R1 = [int64]0; R2 = [int64]0; R3 = [int64]0; R4 = [int64]0; R5 = [int64]0 }
foreach ($row in $classified) {
    if ($row.risk -eq 'R4' -and $row.action -eq 'coberto pela limpeza do diretorio pai') { continue }
    if ($riskBytes.ContainsKey($row.risk)) { $riskBytes[$row.risk] += [int64]$row.allocated }
}
$riskBytes['R1'] = $r1Allocated
$riskBytes['R4'] = $r4HighBytes

$hiber = $rootFiles | Where-Object { $_.name -eq 'hiberfil.sys' } | Select-Object -First 1
$page = $rootFiles | Where-Object { $_.name -eq 'pagefile.sys' } | Select-Object -First 1
$swap = $rootFiles | Where-Object { $_.name -eq 'swapfile.sys' } | Select-Object -First 1
$hiberBytes = [int64]($(if ($hiber -and $hiber.logical) { $hiber.logical } else { 0 }))
$pageBytes = [int64]($(if ($page -and $page.logical) { $page.logical } else { 0 }))
$swapBytes = [int64]($(if ($swap -and $swap.logical) { $swap.logical } else { 0 }))

$recycle = $roots | Where-Object { $_.name -eq '$Recycle.Bin' } | Select-Object -First 1
$recycleBytes = [int64]($(if ($recycle) { $recycle.logical } else { 0 }))

$vhdx = @($classified | Where-Object { $_.ext -in @('.vhdx', '.vhd', '.vmdk') })
$vhdxAllocated = [int64]0
foreach ($v in $vhdx) { $vhdxAllocated += [int64]$v.allocated }

$r2 = @($classified | Where-Object { $_.risk -eq 'R2' } | Sort-Object allocated -Descending)
$r2Bytes = [int64]0
foreach ($row in $r2) { $r2Bytes += [int64]$row.allocated }

$ageLabels = @('ate-30-dias','30-90-dias','90-180-dias','180-365-dias','1-2-anos','acima-2-anos')
$ageBytes = @(0, 0, 0, 0, 0, 0)
$ageFiles = @(0, 0, 0, 0, 0, 0)
foreach ($r in $roots) {
    $b = @($r.ageBytes)
    $c = @($r.ageFiles)
    for ($i = 0; $i -lt 6; $i++) {
        if ($b.Count -gt $i) { $ageBytes[$i] += [int64]$b[$i] }
        if ($c.Count -gt $i) { $ageFiles[$i] += [int64]$c[$i] }
    }
}

$statePath = Join-Path $OutputRoot 'state\execution-state.json'
$state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
$auditId = [string]$state.auditId

$inventory = New-Object System.Collections.Generic.List[object]
$inventory.Add([pscustomobject]@{ Level = 'volume'; Path = $volume.deviceId; LogicalBytes = $sizeBytes; AllocatedBytes = $usedBytes; FreeBytes = $freeBytes; Files = ''; Kind = $volume.fileSystem; Note = 'Capacidade e uso informados pelo Windows. AllocatedBytes nesta linha e o espaco usado do volume, nao a soma dos arquivos.' }) | Out-Null
foreach ($r in ($roots | Sort-Object { [int64]$_.logical } -Descending)) {
    $inventory.Add([pscustomobject]@{ Level = 'raiz'; Path = $r.path; LogicalBytes = [int64]$r.logical; AllocatedBytes = [int64]$r.allocated; FreeBytes = ''; Files = $r.files; Kind = 'diretorio'; Note = ('erros={0}; acesso_negado={1}; reparse_ignorados={2}' -f $r.errors, $r.accessDenied, $r.reparseSkipped) }) | Out-Null
}
foreach ($rf in $rootFiles) {
    if ($rf.logical -and [int64]$rf.logical -ge 16MB) {
        $inventory.Add([pscustomobject]@{ Level = 'arquivo-raiz'; Path = $rf.path; LogicalBytes = [int64]$rf.logical; AllocatedBytes = [int64]$rf.logical; FreeBytes = ''; Files = 1; Kind = 'sistema'; Note = 'Arquivo de sistema na raiz. Nao mover.' }) | Out-Null
    }
}
$notableUnique = @{}
foreach ($d in $notable) {
    $k = ([string]$d.path).ToLowerInvariant()
    if (-not $notableUnique.ContainsKey($k) -or [int64]$d.logical -gt [int64]$notableUnique[$k].logical) { $notableUnique[$k] = $d }
}
$topNotable = @($notableUnique.Values | Where-Object { [int64]$_.logical -ge 100MB } | Sort-Object { [int64]$_.logical } -Descending | Select-Object -First 200)
foreach ($d in $topNotable) {
    $inventory.Add([pscustomobject]@{ Level = 'diretorio'; Path = $d.path; LogicalBytes = [int64]$d.logical; AllocatedBytes = [int64]$d.allocated; FreeBytes = ''; Files = $d.files; Kind = $d.kind; Note = $d.reason }) | Out-Null
}

$largeCols = @('Path','Name','Extension','LogicalBytes','AllocatedBytes','CreatedUtc','LastWriteUtc','LastAccessUtc','AgeBand','Category','Project','SyncState','Risk','Confidence','Justification')
$largeRows = foreach ($row in ($classified | Sort-Object allocated -Descending)) {
    [pscustomobject]@{
        Path = $row.path; Name = $row.name; Extension = $row.ext; LogicalBytes = $row.logical; AllocatedBytes = $row.allocated
        CreatedUtc = $row.createdUtc; LastWriteUtc = $row.writeUtc; LastAccessUtc = $row.accessUtc; AgeBand = $row.ageBand
        Category = $row.category; Project = $row.project; SyncState = $row.sync; Risk = $row.risk; Confidence = $row.confidence; Justification = $row.justification
    }
}
$inactiveRows = foreach ($row in ($classified | Where-Object { $_.ageBand -in @('90-180-dias','180-365-dias','1-2-anos','acima-2-anos') -and $_.risk -in @('R1','R2','R5') } | Sort-Object allocated -Descending | Select-Object -First 2000)) {
    [pscustomobject]@{
        Path = $row.path; LogicalBytes = $row.logical; AllocatedBytes = $row.allocated; LastWriteUtc = $row.writeUtc
        AgeBand = $row.ageBand; Risk = $row.risk; Confidence = $row.confidence; Justification = $row.justification
    }
}
$archiveRows = foreach ($row in $finalR1) {
    [pscustomobject]@{
        Path = $row.path; LogicalBytes = $row.logical; AllocatedBytes = $row.allocated; LastWriteUtc = $row.writeUtc
        Sha256 = $row.sha256; Risk = 'R1'; Confidence = $row.confidence; Justification = $row.justification
    }
}
$cleanupSource = @($r4High) + @($r4Review | Where-Object { $_.risk -eq 'R2' -and [int64]$_.logical -ge 50MB })
$cleanupRows = foreach ($row in ($cleanupSource | Sort-Object { [int64]$_.logical } -Descending)) {
    $official = ''
    if ($row -is [System.Collections.IDictionary] -and $row.Contains('official')) { $official = [string]$row['official'] }
    [pscustomobject]@{
        Path = [string]$row.path; LogicalBytes = [int64]$row.logical; Risk = [string]$row.risk; Confidence = [string]$row.confidence
        Action = [string]$row.action; OfficialCommand = $official; Justification = [string]$row.justification
    }
}
if ($recycleBytes -ge 1MB) {
    $cleanupRows = @($cleanupRows) + [pscustomobject]@{
        Path = 'C:\$Recycle.Bin'; LogicalBytes = $recycleBytes; Risk = 'R4'; Confidence = 'alta'
        Action = 'esvaziar a Lixeira pelo Windows, mediante aprovacao'; OfficialCommand = 'Limpeza de Disco ou esvaziar a Lixeira'
        Justification = 'Conteudo da Lixeira. Nao mover arquivo por arquivo. A exclusao definitiva so ocorre pela acao oficial, apos aprovacao.'
    }
}
$protectedRows = New-Object System.Collections.Generic.List[object]
foreach ($r in $roots) {
    if ($r.name -in @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'System Volume Information', 'Recovery') -or $r.path -match '(?i)\\AppData$') {
        $protectedRows.Add([pscustomobject]@{ Kind = 'area'; Path = $r.path; LogicalBytes = [int64]$r.logical; Risk = 'R0'; Reason = 'Area protegida medida apenas por tamanho.'; Action = 'preservar' }) | Out-Null
    }
}
$protectedRows.Add([pscustomobject]@{ Kind = 'area'; Path = "$env:USERPROFILE\AppData"; LogicalBytes = ''; Risk = 'R0'; Reason = 'Perfil e configuracoes. Caches internos exigem ferramenta oficial e aprovacao propria.'; Action = 'nao mover' }) | Out-Null
foreach ($s in ($sensitive | Select-Object -First 400)) {
    $protectedRows.Add([pscustomobject]@{ Kind = 'padrao-sensivel'; Path = $s.path; LogicalBytes = $s.logical; Risk = 'R0'; Reason = 'Nome compativel com segredo ou certificado. Conteudo nao lido.'; Action = 'preservar' }) | Out-Null
}
foreach ($repo in $repos) {
    if ($repo.profileWorktree -or ([int]$repo.stagedOrModified -gt 0) -or (Test-Corporate ([string]$repo.path))) {
        $protectedRows.Add([pscustomobject]@{ Kind = 'repositorio'; Path = $repo.path; LogicalBytes = $repo.gitDirLogical; Risk = 'R3'; Reason = 'Repositorio com worktree de perfil, alteracoes locais ou sinal corporativo.'; Action = 'preservar' }) | Out-Null
    }
}

Export-Table (Join-Path $report 'disk-inventory.csv') $inventory @('Level','Path','LogicalBytes','AllocatedBytes','FreeBytes','Files','Kind','Note')
Export-Table (Join-Path $report 'large-files.csv') $largeRows $largeCols
Export-Table (Join-Path $report 'inactive-files.csv') $inactiveRows @('Path','LogicalBytes','AllocatedBytes','LastWriteUtc','AgeBand','Risk','Confidence','Justification')
Export-Table (Join-Path $report 'duplicate-files.csv') $dupRows @('groupId','path','logical','allocated','sha256','partialSha256','hardlink','role','risk','recommendation','confidence','note')
Export-Table (Join-Path $report 'protected-files.csv') $protectedRows @('Kind','Path','LogicalBytes','Risk','Reason','Action')
Export-Table (Join-Path $report 'archive-candidates.csv') $archiveRows @('Path','LogicalBytes','AllocatedBytes','LastWriteUtc','Sha256','Risk','Confidence','Justification')
Export-Table (Join-Path $report 'cleanup-candidates.csv') $cleanupRows @('Path','LogicalBytes','Risk','Confidence','Action','OfficialCommand','Justification')

$canonRows = @($finalR1 | Sort-Object path | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.path, $_.logical, $_.writeUtc, $_.sha256 })
$canonText = $canonRows -join $nl
$sha = [Security.Cryptography.SHA256]::Create()
try { $contentHash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonText)))).Replace('-', '').ToLowerInvariant() }
finally { $sha.Dispose() }

$manifestFiles = foreach ($row in ($finalR1 | Sort-Object path)) {
    $rel = $row.path
    if ($rel.Length -ge 3 -and $rel[1] -eq ':') { $rel = $rel.Substring(0, 1) + $rel.Substring(2) }
    [ordered]@{
        path = $row.path
        relativePath = ($rel.TrimStart('\') -replace '\\', '/')
        logical = $row.logical
        allocated = $row.allocated
        writeUtc = $row.writeUtc
        sha256 = $row.sha256
        risk = 'R1'
    }
}
$archiveManifest = [ordered]@{
    version = 1
    kind = 'archive'
    auditId = $auditId
    status = 'pending-approval'
    operation = 'none'
    recommendedOperation = 'move-same-volume'
    destination = $null
    destinationNote = 'Nao escolhido. Ha um unico volume. Criar a pasta nao libera espaco. A remocao local depois do upload exige aprovacao separada.'
    deleteSourceAfterVerification = $false
    contentSha256 = $contentHash
    fileCount = @($manifestFiles).Count
    logicalBytes = $r1Bytes
    allocatedBytes = $r1Allocated
    files = @($manifestFiles)
    approval = [ordered]@{ status = 'pending'; statement = $null; approvedAt = $null; approver = $null }
}
$restoreManifest = [ordered]@{
    version = 1
    kind = 'restore'
    auditId = $auditId
    status = 'pending-approval'
    note = 'Nenhum arquivo foi movimentado. Este manifesto descreve como a restauracao devera funcionar depois de uma movimentacao aprovada.'
    files = @($manifestFiles)
    approval = [ordered]@{ status = 'pending'; statement = $null; approvedAt = $null; approver = $null }
}
Write-JsonFile (Join-Path $OutputRoot 'manifests\archive-manifest.json') $archiveManifest
Write-JsonFile (Join-Path $OutputRoot 'manifests\restore-manifest.json') $restoreManifest

$topRoots = @($roots | Sort-Object { [int64]$_.logical } -Descending | Select-Object -First 12)
$topNested = @($topNotable | Select-Object -First 15)
$dirtyRepos = @($repos | Where-Object { $_.stagedOrModified -and [int]$_.stagedOrModified -gt 0 })
$profileRepo = @($repos | Where-Object { $_.profileWorktree }) | Select-Object -First 1

$summary = [ordered]@{
    auditId = $auditId
    generatedAt = (Get-Date).ToString('o')
    volumeSizeBytes = $sizeBytes
    volumeFreeBytes = $freeBytes
    volumeUsedBytes = $usedBytes
    summedLogicalBytes = $sumLogical
    summedAllocatedApproxBytes = $sumAllocated
    gapBytes = ($usedBytes - $sumLogical)
    r1Count = $finalR1.Count
    r1LogicalBytes = $r1Bytes
    r1AllocatedBytes = $r1Allocated
    r4HighLogicalBytes = $r4HighBytes
    r4HighCount = @($r4High).Count
    r2AllocatedBytes = $r2Bytes
    r2Count = @($r2).Count
    recycleBytes = $recycleBytes
    hiberBytes = $hiberBytes
    pageBytes = $pageBytes
    swapBytes = $swapBytes
    vhdxAllocatedBytes = $vhdxAllocated
    vhdxCount = @($vhdx).Count
    largeFileCount = $classified.Count
    repoCount = @($repos).Count
    dirtyRepoCount = @($dirtyRepos).Count
    profileIsGitWorktree = [bool]$profileRepo
    duplicateRowCount = $dupRows.Count
    sensitiveCount = $sensitive.Count
    conservativeArchiveBytes = $r1Allocated
    conservativeCleanupBytes = $r4HighBytes
    temporarySpaceForCopyBytes = $r1Allocated
    temporarySpaceForMoveBytes = 0
    freeAfterExternalArchiveAndCleanupBytes = ($freeBytes + $r1Allocated + $r4HighBytes)
}
Write-JsonFile (Join-Path $OutputRoot 'state\analysis-summary.json') $summary

$rootLines = foreach ($r in $topRoots) { '| {0} | {1} | {2} | {3} |' -f $r.path, (Format-Bytes ([int64]$r.logical)), (Format-Bytes ([int64]$r.allocated)), $r.files }
$nestedLines = foreach ($d in $topNested) { '| {0} | {1} | {2} |' -f $d.path, (Format-Bytes ([int64]$d.logical)), $d.kind }
$ageLines = for ($i = 0; $i -lt 6) { '| {0} | {1} | {2} |' -f $ageLabels[$i], (Format-Bytes ([int64]$ageBytes[$i])), $ageFiles[$i] }
$r1Lines = foreach ($row in ($finalR1 | Sort-Object allocated -Descending | Select-Object -First 40)) { '| {0} | {1} | {2} |' -f $row.path, (Format-Bytes ([int64]$row.allocated)), $row.confidence }
if (-not $r1Lines) { $r1Lines = '| Nenhum arquivo atingiu o criterio conservador de R1. |  |  |' }
$r4Lines = foreach ($row in ($r4High | Sort-Object logical -Descending | Select-Object -First 25)) { '| {0} | {1} | {2} |' -f $row.path, (Format-Bytes ([int64]$row.logical)), $row.official }
if (-not $r4Lines) { $r4Lines = '| Nenhum cache de alta confianca acima do recorte. |  |  |' }
$r2Lines = foreach ($row in ($r2 | Select-Object -First 25)) { '| {0} | {1} | {2} |' -f $row.path, (Format-Bytes ([int64]$row.allocated)), $row.category }
if (-not $r2Lines) { $r2Lines = '| Nenhum arquivo grande foi colocado em revisao. |  |  |' }
$gapNote = if ($sumLogical -gt $usedBytes) {
    'A soma logica ficou acima do espaco usado do volume. Isso e compativel com arquivos esparsos ou discos virtuais dinamicos, cujo tamanho logico e maior que o espaco fisicamente ocupado.'
} else {
    'A soma logica ficou abaixo do espaco usado do volume. A diferenca cabe em arquivos inacessiveis, metadados, folga de cluster, hard links e itens que o Windows nao deixou ler.'
}

$limitations = @($limitations) + 'Duplicatas grandes foram conferidas por amostra de 64 KB no inicio e no fim. O SHA-256 completo ficou restrito a grupos de ate 3 arquivos com no maximo 32 MB cada, para nao sobrecarregar o disco. Sem hash completo, nada e tratado como copia confirmada.'
$exec = @"
# Relatorio executivo da auditoria de armazenamento

Auditoria: $auditId  
Gerado em: $($summary.generatedAt)  
Modo: somente leitura. Nenhum arquivo do usuario foi movido, compactado ou apagado.

## Espaco do volume

| Medida | Valor |
| --- | ---: |
| Volume | $($volume.deviceId) $($volume.fileSystem) |
| Capacidade | $(Format-Bytes $sizeBytes) |
| Espaco usado, segundo o Windows | $(Format-Bytes $usedBytes) |
| Espaco livre | $(Format-Bytes $freeBytes) |
| Soma logica dos arquivos legiveis | $(Format-Bytes $sumLogical) |
| Soma alocada aproximada | $(Format-Bytes $sumAllocated) |
| Diferenca entre usado e soma logica | $(Format-Bytes ([int64]($usedBytes - $sumLogical))) |

$gapNote

O espaco livre nao aumenta ao criar ``ARCHIVE_FOR_GOOGLE_DRIVE`` neste disco. So ha o volume C:. Uma movimentacao dentro de C: muda o caminho e conserva o mesmo consumo. O espaco volta somente depois que a copia local e removida, em uma aprovacao posterior e independente, quando o arquivo ja estiver no Google Drive e o hash tiver sido conferido.

## Maiores consumidores de primeiro nivel

| Caminho | Tamanho logico | Aproximacao alocada | Arquivos |
| --- | ---: | ---: | ---: |
$($rootLines -join $nl)

## Maiores diretorios internos

Estes valores ja estao contidos nas raizes acima. Nao devem ser somados de novo a capacidade do disco.

| Caminho | Tamanho logico | Tipo |
| --- | ---: | --- |
$($nestedLines -join $nl)

## Distribuicao pela ultima modificacao

Isto nao mede abandono. A data de acesso foi registrada na varredura quando existia, e foi ignorada na classificacao. A politica observada foi: $($environment.lastAccessPolicy)

| Faixa de ultima modificacao | Bytes logicos | Arquivos |
| --- | ---: | ---: |
$($ageLines -join $nl)

## Ganho potencial sem contar duas vezes

| Categoria | Espaco | Entra no ganho conservador | Quando o espaco voltaria |
| --- | ---: | --- | --- |
| R1 arquivamento | $(Format-Bytes $r1Allocated) em $($finalR1.Count) arquivos | Sim | Depois do upload validado e de uma aprovacao propria para apagar a copia local |
| R4 caches regeneraveis de alta confianca | $(Format-Bytes $r4HighBytes) | Sim, como limpeza local | Depois da limpeza oficial aprovada |
| R2 revisao humana | $(Format-Bytes $r2Bytes) | Nao | Somente se uma revisao futura reclassificar |
| Lixeira | $(Format-Bytes $recycleBytes) | Nao, item separado | Ao esvaziar a Lixeira, se aprovado |
| Hibernacao (hiberfil.sys) | $(Format-Bytes $hiberBytes) | Nao | Somente com powercfg, privilegio administrativo e aceitando perder a hibernacao e a inicializacao rapida |
| pagefile.sys | $(Format-Bytes $pageBytes) | Nao | Arquivo de sistema em uso |
| swapfile.sys | $(Format-Bytes $swapBytes) | Nao | Arquivo de sistema |
| Discos virtuais VHD/VHDX/VMDK | $(Format-Bytes $vhdxAllocated) alocados, em $(@($vhdx).Count) arquivos | Nao | Plano proprio de Docker, WSL ou Hyper-V. Nao mover o arquivo |

Ganho conservador combinado, ainda nao realizado: $(Format-Bytes ($r1Allocated + $r4HighBytes)).

Espaco livre estimado se esse ganho conservador se concretizar: $(Format-Bytes ($freeBytes + $r1Allocated + $r4HighBytes)). Esta conta nao inclui Lixeira, hibernacao, revisao R2 nem discos virtuais.

Espaco temporario: 0 bytes para uma movimentacao no mesmo volume; $(Format-Bytes $r1Allocated) livres adicionais se a estrategia escolhida for copiar antes de apagar. Hoje ha $(Format-Bytes $freeBytes) livres, entao a copia caberia, mas ela reduziria o espaco livre ate a remocao da origem.

## Candidatos a arquivamento (R1)

| Arquivo | Ocupacao | Confianca |
| --- | ---: | --- |
$($r1Lines -join $nl)

## Candidatos a limpeza regeneravel (R4, alta confianca)

| Diretorio | Tamanho logico | Procedimento |
| --- | ---: | --- |
$($r4Lines -join $nl)

## Revisao humana (R2), nao autorizada

| Arquivo | Ocupacao | Categoria |
| --- | ---: | --- |
$($r2Lines -join $nl)

## O que preservar

- Windows, Program Files, ProgramData, Recovery e System Volume Information.
- AppData, exceto caches tratados por ferramenta oficial e somente com aprovacao.
- Repositorios Git e SVN, principalmente os que tem alteracoes locais. Repositorios com alteracoes: $(@($dirtyRepos).Count) de $(@($repos).Count).
- O perfil do usuario $(if ($profileRepo) { 'e um worktree Git. Mover arquivo rastreado alteraria esse repositorio.' } else { 'nao foi identificado como worktree Git na raiz.' })
- Bancos, backups, dumps, discos virtuais, VPN, chaves, certificados e caminhos com sinal corporativo generico.
- Arquivos de nuvem sob demanda. Google DriveFS: $($environment.cloud.googleDriveFs). OneDrive UserFolder: $(@($environment.cloud.oneDriveFolder) -join ', ')

## Limitacoes

$(($limitations | ForEach-Object { "- $_" }) -join $nl)

## Recomendacoes, nesta ordem

1. Nao criar a pasta de arquivamento e nao mover nada ate a aprovacao explicita do manifesto.
2. Decidir primeiro sobre os caches R4 de alta confianca, porque a recuperacao e local e nao depende do Google Drive.
3. Tratar Docker, WSL e VHDX em um plano separado, sem mover os discos virtuais.
4. Deixar hibernacao e pagefile fora desta leva. Sao decisoes de sistema, com efeito colateral.
5. Revisar a lista R2 individualmente se quiser ampliar o ganho alem do cenario conservador.
6. So depois do upload manual e da conferencia de hash, abrir uma aprovacao nova para apagar a copia local.

Nenhuma destas recomendacoes foi executada.
"@
Set-Content -LiteralPath (Join-Path $report 'executive-summary.md') -Value $exec -Encoding UTF8

$riskDoc = @"
# Analise de risco

A classificacao segue a ordem R0, R3, R4, R1, R2, R5. O primeiro criterio que se aplica vence. Incerteza permanece em R5 ou R2. A data de ultimo acesso nao promove nem rebaixa arquivo.

| Nivel | Arquivos grandes classificados | Ocupacao considerada | Acao |
| --- | ---: | ---: | --- |
| R0 | area protegida, segredo ou banco | ver protected-files.csv | Preservar |
| R1 | $($finalR1.Count) | $(Format-Bytes $r1Allocated) | Arquivar somente com manifesto aprovado |
| R2 | $(@($r2).Count) | $(Format-Bytes $r2Bytes) | Revisao humana |
| R3 | corporativo, backup, disco virtual, nuvem | incluido em large-files.csv | Preservar |
| R4 | $(@($r4High).Count) diretorios de alta confianca | $(Format-Bytes $r4HighBytes) logicos | Limpeza oficial, com aprovacao |
| R5 | restante sem evidencia | preservado | Preservar |

Arquivos dentro de um diretorio R4 nao entram de novo na soma R1. Diretorios R4 aninhados contribuem uma vez, pelo caminho mais externo.

## Sinais corporativos

Caminhos com Proposta ou Confidencial ficam em R3. Eles nao entram no manifesto do Google Drive pessoal. Bancos ``.mdf``, ``.ldf`` e ``.ndf`` ficam em R0 mesmo quando estao na pasta do usuario. Palavras adicionais de cliente devem ser incluidas na expressao de classificacao antes da auditoria.

## Nuvem

Google DriveFS presente: $($environment.cloud.googleDriveFs). Volume virtual adicional: $($environment.cloud.googleDriveVirtualVolume).  
$(@($environment.cloud.notes) -join ' ')

Placeholders com atributo offline ou recall-on-data-access foram marcados como R3 e nao tiveram o tamanho logico contado como espaco recuperavel.

## Repositorios

Total encontrado: $(@($repos).Count). Com alteracoes rastreadas: $(@($dirtyRepos).Count).  
Worktree na raiz do perfil: $(if ($profileRepo) { 'sim, ' + $profileRepo.path } else { 'nao' }).

Projetos nao foram colocados no manifesto de arquivamento. Idade do ultimo commit, isoladamente, nao torna um projeto descartavel.
"@
Set-Content -LiteralPath (Join-Path $report 'risk-analysis.md') -Value $riskDoc -Encoding UTF8

$plan = @"
# Plano de arquivamento

Status: aguardando aprovacao. A pasta ``ARCHIVE_FOR_GOOGLE_DRIVE`` nao foi criada.

## Destino

Ha um unico volume fixo, C:, com $(Format-Bytes $freeBytes) livres. O destino recomendado, ainda nao aprovado, e:

``C:\ARCHIVE_FOR_GOOGLE_DRIVE``

Esse caminho fica fora do perfil e fora do worktree Git do usuario. Gravar em ``C:\`` pode falhar sem privilegio elevado. Isso so sera testado depois da aprovacao, sem solicitar administrador automaticamente. Se ``C:\`` nao for gravavel, o plano para e pede outro destino. Nao usar a pasta do perfil como alternativa silenciosa, porque ela pode ser um repositorio Git.

Estrutura prevista, preservando volume e caminho relativo:

``````
ARCHIVE_FOR_GOOGLE_DRIVE/
  C/
    Users/HOME/...
  99_MANIFESTOS/
``````

As categorias 01 a 08 do pedido sao pastas logicas. O caminho relativo original continua abaixo do volume de origem para evitar colisao e permitir a volta ao lugar certo. O manifesto guarda os dois.

## O que entraria

Somente os arquivos R1 de ``archive-candidates.csv``. Contagem: $($finalR1.Count). Ocupacao: $(Format-Bytes $r1Allocated). Hash do conjunto: ``$contentHash``.

Nao entram corporativos, bancos, segredos, projetos, caches, discos virtuais nem nada em R2, R3, R0 ou R5.

## Operacao, quando for aprovada

1. Recarregar o manifesto e exigir a frase exata de aprovacao.
2. Recusar a execucao se o hash do conjunto mudou.
3. Reler tamanho e data de cada arquivo. Se mudou desde a auditoria, parar sem mover o lote.
4. Verificar se o destino ja tem arquivo no caminho final. Se tiver, parar sem sobrescrever.
5. Calcular SHA-256 antes da movimentacao e comparar com o manifesto.
6. No mesmo volume, mover o arquivo e conferir o hash no destino. Entre volumes, copiar, conferir e so entao pedir outra aprovacao para apagar a origem.
7. Nao usar espelhamento. Nao apagar a origem nesta etapa.
8. Registrar cada passo em ``logs``.

Espaco temporario para a movimentacao no mesmo volume: nenhum. Espaco temporario se for copia: $(Format-Bytes $r1Allocated).

## Limpeza, plano separado

Os diretorios R4 nao vao para o Google Drive. Eles seriam removidos por comando oficial, cada familia com aprovacao propria:

$(($r4High | Select-Object -First 20 | ForEach-Object { '- `{0}` ({1}) via {2}' -f $_.path, (Format-Bytes ([int64]$_.logical)), $_.official }) -join $nl)

Lixeira: $(Format-Bytes $recycleBytes), somente pela funcao do Windows.

Hibernacao, Docker e WSL nao fazem parte deste manifesto.

## Restauracao

``restore.ps1`` copia o arquivo de volta para o caminho original, confere o SHA-256 e nao apaga o arquivo arquivado. Se o original ja existir, a restauracao para, a menos que exista uma aprovacao especifica de substituicao. Nada disso foi executado.

## Google Drive

O upload e manual. Depois do upload, a auditoria pede confirmacao de que o arquivo abre no Drive e de que o hash confere. A pasta local nao sera removida so porque a sincronizacao comecou.
"@
Set-Content -LiteralPath (Join-Path $report 'archive-plan.md') -Value $plan -Encoding UTF8

$state.phase = 'awaiting-approval'
$state.updatedAt = (Get-Date).ToString('o')
$state.destructiveOperationsPerformed = $false
$state.movementApproved = $false
Write-JsonFile $statePath $state
Write-Log 'Relatorios e manifestos pendentes gravados. Nenhuma movimentacao executada.'
