#Requires -Version 5.1
<#
  Auditoria somente leitura.
  Grava apenas dentro de storage-optimizer.
  Nao segue reparse points, nao le conteudo de segredos, nao move nem apaga arquivos do usuario.
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [switch]$Resume
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not $OutputRoot) {
    $OutputRoot = Split-Path -Parent $PSScriptRoot
}
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)

function Assert-UnderOutput {
    param([Parameter(Mandatory = $true)][string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    $root = $OutputRoot.TrimEnd('\') + '\'
    if (-not $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase) -and
        -not $full.Equals($OutputRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Recusa de gravacao fora da pasta da auditoria: $full"
    }
}

function Ensure-Dir([string]$Path) {
    Assert-UnderOutput $Path
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
}

function ConvertTo-JsonSafe($Object, [int]$Depth = 8) {
    if ($null -eq $Object) { return 'null' }
    if ($Object -is [string] -or $Object -is [System.ValueType]) {
        return ($Object | ConvertTo-Json -Depth $Depth -Compress:$false)
    }
    if ($Object -is [System.Collections.IList]) {
        $list = @($Object)
        if ($list.Count -eq 0) { return '[]' }
        if ($list.Count -eq 1) {
            return '[' + (ConvertTo-JsonSafe $list[0] $Depth) + ']'
        }
        return ($list | ConvertTo-Json -Depth $Depth -Compress:$false)
    }
    return ($Object | ConvertTo-Json -Depth $Depth -Compress:$false)
}

function Write-JsonFile([string]$Path, $Object) {
    Assert-UnderOutput $Path
    $json = ConvertTo-JsonSafe $Object 8
    [IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding $true))
}

function Write-Log([string]$Message) {
    $line = '{0} {1}' -f (Get-Date).ToString('s'), $Message
    Write-Output $line
    $log = Join-Path $OutputRoot 'logs\scan.log'
    Assert-UnderOutput $log
    [IO.File]::AppendAllText($log, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding $true))
}

function Update-State([string]$Phase, $Extra) {
    $statePath = Join-Path $OutputRoot 'state\execution-state.json'
    $state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
    $state.phase = $Phase
    $state.updatedAt = (Get-Date).ToString('o')
    $state.destructiveOperationsPerformed = $false
    $state.movementApproved = $false
    if ($Extra) {
        foreach ($k in $Extra.Keys) {
            $state | Add-Member -NotePropertyName $k -NotePropertyValue $Extra[$k] -Force
        }
    }
    Write-JsonFile $statePath $state
}

function Get-FileLengthOrDir([string]$Path) {
    try {
        $fi = New-Object System.IO.FileInfo $Path
        if ($fi.Exists) { return [int64]$fi.Length }
    } catch { }
    try {
        $quoted = $Path.Replace('"', '')
        $raw = & cmd.exe /c "dir /a /-c `"$quoted`""
        foreach ($line in $raw) {
            if ($line -match '^\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}\s+(\d+)\s+') {
                return [int64]$Matches[1]
            }
        }
    } catch { }
    return $null
}

function Hide-Remote([string]$Url) {
    if ([string]::IsNullOrWhiteSpace($Url)) { return $null }
    $trim = $Url.Trim()
    $noScheme = $trim -replace '^[a-zA-Z0-9+.-]+://', ''
    $noUser = $noScheme -replace '^[^/\s]+@', ''
    $hostPart = ($noUser -split '[:/]')[0]
    if ([string]::IsNullOrWhiteSpace($hostPart)) { return 'desconhecido' }
    return $hostPart.ToLowerInvariant()
}

function Invoke-GitReadOnly {
    param(
        [Parameter(Mandatory = $true)][string]$Repo,
        [Parameter(Mandatory = $true)][string]$GitArgs
    )
    $allowed = @('rev-parse', 'log', 'remote', 'status', 'ls-files', 'check-ignore')
    $first = ($GitArgs -split '\s+')[0]
    if ($allowed -notcontains $first) {
        throw "Comando git nao permitido: $first"
    }
    $argList = @('--no-optional-locks', '-C', $Repo) + ($GitArgs -split '\s+')
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & git.exe @argList 2>&1
        $text = foreach ($row in @($output)) {
            if ($row -is [System.Management.Automation.ErrorRecord]) { $row.ToString() }
            else { [string]$row }
        }
        return @($text | Where-Object { $_ -ne $null -and $_ -ne '' })
    } finally {
        $ErrorActionPreference = $prev
    }
}

$stateDir = Join-Path $OutputRoot 'state'
$scanDir = Join-Path $stateDir 'scan'
$rootsDir = Join-Path $scanDir 'roots'
$logDir = Join-Path $OutputRoot 'logs'
Ensure-Dir $stateDir
Ensure-Dir $scanDir
Ensure-Dir $rootsDir
Ensure-Dir $logDir
Ensure-Dir (Join-Path $OutputRoot 'reports')
Ensure-Dir (Join-Path $OutputRoot 'manifests')

$statePath = Join-Path $stateDir 'execution-state.json'
if (-not (Test-Path -LiteralPath $statePath)) {
    throw "execution-state.json ausente. A auditoria precisa ser iniciada pela estrutura do workspace."
}

$state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
$existingAudit = $null
$existingStart = $null
if ($state.PSObject.Properties.Name -contains 'auditId') { $existingAudit = [string]$state.auditId }
if ($state.PSObject.Properties.Name -contains 'startedAt') { $existingStart = [string]$state.startedAt }
if (-not $Resume -or [string]::IsNullOrWhiteSpace($existingAudit)) {
    $auditId = [guid]::NewGuid().ToString()
} else {
    $auditId = $existingAudit
}

if (-not $Resume) {
    Get-ChildItem -LiteralPath $rootsDir -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Assert-UnderOutput $_.FullName
        [IO.File]::Delete($_.FullName)
    }
}

$completedPath = Join-Path $scanDir 'completed-roots.json'
if ($Resume -and (Test-Path -LiteralPath $completedPath)) {
    $completed = @(Get-Content -LiteralPath $completedPath -Raw -Encoding UTF8 | ConvertFrom-Json)
} else {
    $completed = @()
    Write-JsonFile $completedPath @()
}

Write-JsonFile $statePath ([ordered]@{
    version = 1
    mode = 'read-only'
    phase = 'diagnosis'
    auditId = $auditId
    startedAt = $(if ($existingStart) { $existingStart } else { (Get-Date).ToString('o') })
    updatedAt = (Get-Date).ToString('o')
    destructiveOperationsPerformed = $false
    movementApproved = $false
    outputRoot = $OutputRoot
    limitations = @()
})

Write-Log "Auditoria $auditId iniciada. Modo somente leitura. Resume=$Resume"

$walker = Join-Path $PSScriptRoot 'lib\SafeTreeWalker.cs'
if (-not ('StorageOptimizer.SafeTreeWalker' -as [type])) {
    Add-Type -Path $walker -ErrorAction Stop
}

Write-Log 'Coletando sistema, discos e perfis'
$os = Get-CimInstance Win32_OperatingSystem
$logical = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')
$drives = @()
try { $drives = @(Get-CimInstance Win32_DiskDrive) } catch { $drives = @() }
$volumes = @()
try { $volumes = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveType -eq 'Fixed' }) } catch { $volumes = @() }

$lastAccess = $null
try {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $lastAccess = ((& fsutil.exe behavior query disablelastaccess 2>&1 | ForEach-Object { "$_" }) -join ' ').Trim()
    $ErrorActionPreference = $prev
} catch { $lastAccess = "indisponivel: $($_.Exception.Message)" }

$shellFolders = @{}
try {
    $sf = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    foreach ($p in $sf.PSObject.Properties) {
        if ($p.Name -in @('Desktop', 'Personal', 'My Pictures', 'My Video', 'My Music', '{374DE290-123F-4565-9164-39C4925E467B}', 'Local AppData', 'AppData')) {
            $shellFolders[$p.Name] = [string]$p.Value
        }
    }
} catch {
    $shellFolders['erro'] = $_.Exception.Message
}

$cloud = [ordered]@{
    oneDriveFolder = $null
    oneDriveClient = (Test-Path -LiteralPath "$env:LOCALAPPDATA\Microsoft\OneDrive")
    googleDriveFs = (Test-Path -LiteralPath "$env:LOCALAPPDATA\Google\DriveFS")
    googleDriveVirtualVolume = $false
    dropbox = (Test-Path -LiteralPath "$env:USERPROFILE\Dropbox")
    notes = @()
}
try {
    $odAccounts = Get-ChildItem 'HKCU:\Software\Microsoft\OneDrive\Accounts' -ErrorAction SilentlyContinue
    $folders = @()
    foreach ($acc in @($odAccounts)) {
        $props = Get-ItemProperty $acc.PSPath
        if ($props.UserFolder) { $folders += [string]$props.UserFolder }
    }
    $cloud.oneDriveFolder = @($folders | Select-Object -Unique)
} catch {
    $cloud.notes += 'Registro do OneDrive nao lido: ' + $_.Exception.Message
}
if (-not $cloud.oneDriveFolder -or $cloud.oneDriveFolder.Count -eq 0) {
    $cloud.notes += 'Cliente OneDrive pode estar presente, mas nenhuma biblioteca UserFolder foi encontrada.'
}
if ($cloud.googleDriveFs) {
    $cloud.notes += 'Google Drive File Stream/DriveFS esta instalado. Nenhum volume alem de C: foi visto no diagnostico inicial; o conteudo em DriveFS sera tratado como cache ou nuvem, nao como candidato comum.'
}

function Invoke-ReadOnlyTool([string]$Exe, [string[]]$ToolArgs) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Exe @ToolArgs 2>&1
        return (($output | ForEach-Object { "$_" }) -join [Environment]::NewLine).Trim()
    } finally {
        $ErrorActionPreference = $prev
    }
}
$wslText = $null
try { $wslText = Invoke-ReadOnlyTool 'wsl.exe' @('-l', '-v') } catch { $wslText = "indisponivel: $($_.Exception.Message)" }
$dockerText = $null
try { $dockerText = Invoke-ReadOnlyTool 'docker.exe' @('system', 'df') } catch { $dockerText = "indisponivel: $($_.Exception.Message)" }

$envObj = [ordered]@{
    capturedAt = (Get-Date).ToString('o')
    os = [ordered]@{
        caption = [string]$os.Caption
        version = [string]$os.Version
        architecture = [string]$os.OSArchitecture
        lastBoot = $os.LastBootUpTime.ToString('o')
        systemDrive = $env:SystemDrive
        userName = $env:USERNAME
        userProfile = $env:USERPROFILE
        psVersion = $PSVersionTable.PSVersion.ToString()
    }
    lastAccessPolicy = $lastAccess
    lastAccessReliable = $false
    lastAccessNote = 'disablelastaccess nao e evidencia de uso. Mesmo quando a atualizacao esta habilitada, o ultimo acesso pode estar atrasado ou nao representar utilizacao real. A classificacao usa a data de modificacao apenas como indicador auxiliar.'
    logicalDisks = @(foreach ($d in $logical) {
        [ordered]@{
            deviceId = $d.DeviceID
            volumeName = $d.VolumeName
            fileSystem = $d.FileSystem
            sizeBytes = [int64]$d.Size
            freeBytes = [int64]$d.FreeSpace
            usedBytes = [int64]($d.Size - $d.FreeSpace)
        }
    })
    physicalDisks = @(foreach ($d in $drives) {
        [ordered]@{
            model = [string]$d.Model
            interface = [string]$d.InterfaceType
            sizeBytes = [int64]$d.Size
            status = [string]$d.Status
            mediaType = [string]$d.MediaType
        }
    })
    volumes = @(foreach ($v in $volumes) {
        [ordered]@{
            driveLetter = [string]$v.DriveLetter
            label = [string]$v.FileSystemLabel
            fileSystem = [string]$v.FileSystem
            health = [string]$v.HealthStatus
            sizeBytes = [int64]$v.Size
            freeBytes = [int64]$v.SizeRemaining
        }
    })
    shellFolders = $shellFolders
    cloud = $cloud
    wsl = $wslText
    docker = $dockerText
    profiles = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $isReparse = ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
        if (-not $_.PSIsContainer) { return }
        [ordered]@{ name = $_.Name; path = $_.FullName; reparse = $isReparse }
    })
}
Write-JsonFile (Join-Path $scanDir 'environment.json') $envObj
Write-Log 'Diagnostico de ambiente gravado'

$rootFiles = @()
Get-ChildItem -LiteralPath ($env:SystemDrive + '\') -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
    $len = Get-FileLengthOrDir $_.FullName
    $rootFiles += [ordered]@{
        path = $_.FullName
        name = $_.Name
        logical = $len
        attributes = $_.Attributes.ToString()
        writeUtc = $(try { $_.LastWriteTimeUtc.ToString('o') } catch { '' })
    }
}
Write-JsonFile (Join-Path $scanDir 'root-files.json') $rootFiles
Write-Log ("Arquivos na raiz de C: enumerados: {0}" -f $rootFiles.Count)

$expandList = New-Object System.Collections.Generic.List[string]
$usersRoot = Join-Path $env:SystemDrive 'Users'
if (Test-Path -LiteralPath $usersRoot) { $expandList.Add($usersRoot) }
if ($env:USERPROFILE -and (Test-Path -LiteralPath $env:USERPROFILE)) {
    $expandList.Add($env:USERPROFILE)
    foreach ($sub in @('AppData', 'AppData\Local', 'AppData\Roaming', 'AppData\LocalLow')) {
        $profileChild = Join-Path $env:USERPROFILE $sub
        if (Test-Path -LiteralPath $profileChild) { $expandList.Add($profileChild) }
    }
}
Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
    if (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $expandList.Add($_.FullName) }
}
foreach ($wellKnown in @('Program Files', 'Program Files (x86)', 'ProgramData', 'Windows')) {
    $wellKnownPath = Join-Path ($env:SystemDrive + '\') $wellKnown
    if (Test-Path -LiteralPath $wellKnownPath) { $expandList.Add($wellKnownPath) }
}
Get-ChildItem -LiteralPath ($env:SystemDrive + '\') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
    if (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $expandList.Add($_.FullName) }
}
$expand = @($expandList | Select-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })

$systemNames = @(
    'Windows', 'Program Files', 'Program Files (x86)', 'ProgramData',
    'Recovery', 'System Volume Information', '$Recycle.Bin', 'Config.Msi', 'MSOCache', '$SysReset'
)

$top = @(Get-ChildItem -LiteralPath ($env:SystemDrive + '\') -Force -Directory -ErrorAction SilentlyContinue | Where-Object {
    ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0
})
$priority = @{
    'Users' = 0
    'tmp' = 1
    'logs' = 2
    'SQL2019' = 3
    'Oracle' = 4
    'Python310' = 5
    'inetpub' = 6
    'Microsoft' = 7
    'Program Files' = 20
    'Program Files (x86)' = 21
    'ProgramData' = 22
    'Windows' = 30
}
$top = $top | Sort-Object { if ($priority.ContainsKey($_.Name)) { $priority[$_.Name] } else { 10 } }, Name

$heartbeat = Join-Path $scanDir 'heartbeat.txt'
$index = @()
foreach ($dir in $top) {
    $safe = ($dir.Name -replace '[^A-Za-z0-9._-]', '_')
    if ($completed -contains $safe) {
        Write-Log "Pulando raiz ja concluida: $($dir.FullName)"
        continue
    }
    $rich = $systemNames -notcontains $dir.Name
    $minBytes = $(if ($rich) { 30MB } else { 100MB })
    Write-Log ("Medindo {0} (rich={1}, limiar={2} MB). Sem seguir juncoes." -f $dir.FullName, $rich, [int]($minBytes / 1MB))
    Update-State 'scan' @{ currentRoot = $dir.FullName }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $large = Join-Path $rootsDir ($safe + '.large.jsonl')
    $notable = Join-Path $rootsDir ($safe + '.notable.jsonl')
    $marker = Join-Path $rootsDir ($safe + '.markers.jsonl')
    $sensitive = Join-Path $rootsDir ($safe + '.sensitive.jsonl')
    foreach ($p in @($large, $notable, $marker, $sensitive)) { Assert-UnderOutput $p }
    $result = [StorageOptimizer.SafeTreeWalker]::Execute(
        $dir.FullName, $large, $notable, $marker, $sensitive, $heartbeat, $OutputRoot, [int64]$minBytes, [bool]$rich, [string[]]$expand)
    $sw.Stop()
    $summary = [ordered]@{
        name = $dir.Name
        path = $dir.FullName
        rich = $rich
        elapsedSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        logical = $result.Logical
        allocated = $result.Allocated
        files = $result.Files
        dirs = $result.Dirs
        errors = $result.Errors
        accessDenied = $result.AccessDenied
        reparseSkipped = $result.ReparseSkipped
        depthLimited = $result.DepthLimited
        largeWritten = $result.LargeWritten
        largeTruncated = $result.LargeTruncated
        maxWriteUtc = $result.MaxWriteUtc
        ageBytes = @($result.AgeBytes0, $result.AgeBytes1, $result.AgeBytes2, $result.AgeBytes3, $result.AgeBytes4, $result.AgeBytes5)
        ageFiles = @($result.AgeFiles0, $result.AgeFiles1, $result.AgeFiles2, $result.AgeFiles3, $result.AgeFiles4, $result.AgeFiles5)
        cloudLogical = $result.CloudLogical
        cloudAllocated = $result.CloudAllocated
        sparseLogical = $result.SparseLogical
        sparseAllocated = $result.SparseAllocated
        topExtensions = $(if ($result.TopExtensionsJson) { $result.TopExtensionsJson | ConvertFrom-Json } else { @() })
    }
    Write-JsonFile (Join-Path $rootsDir ($safe + '.summary.json')) $summary
    $completed += $safe
    Write-JsonFile $completedPath $completed
    $index += $summary
    Write-Log ("Concluido {0}: logico={1} arquivos={2} erros={3} acesso_negado={4} reparse={5} em {6}s" -f $dir.Name, $result.Logical, $result.Files, $result.Errors, $result.AccessDenied, $result.ReparseSkipped, $summary.elapsedSeconds)
}

if (-not $Resume) {
    # index rebuilt below from disk
}
$index = @()
Get-ChildItem -LiteralPath $rootsDir -Filter '*.summary.json' | ForEach-Object {
    $index += (Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json)
}
Write-JsonFile (Join-Path $scanDir 'roots-index.json') @($index)
Write-Log 'Indice de raizes gravado'

Write-Log 'Coletando metadados Git somente leitura'
$repos = @{}
Get-ChildItem -LiteralPath $rootsDir -Filter '*.markers.jsonl' | ForEach-Object {
    foreach ($line in [IO.File]::ReadLines($_.FullName)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $row = $line | ConvertFrom-Json } catch { continue }
        if ($row.marker -eq 'git-repo' -or $row.marker -eq 'svn-repo') {
            $repos[$row.path] = $row
        }
    }
}

$gitOut = @()
$repoItems = @($repos.GetEnumerator() | Sort-Object { $_.Value.logical } -Descending)
$detailed = 0
foreach ($item in $repoItems) {
    $repoPath = [string]$item.Key
    $marker = $item.Value
    $entry = [ordered]@{
        path = $repoPath
        kind = [string]$marker.marker
        gitDirLogical = [int64]$marker.logical
        branch = $null
        lastCommit = $null
        remoteHost = $null
        trackedFiles = $null
        stagedOrModified = $null
        untracked = $null
        profileWorktree = ($repoPath.TrimEnd('\') -eq $env:USERPROFILE.TrimEnd('\'))
        statusSample = @()
        error = $null
    }
    if ($marker.marker -eq 'git-repo') {
        try {
            $entry.branch = (Invoke-GitReadOnly -Repo $repoPath -GitArgs 'rev-parse --abbrev-ref HEAD' | Out-String).Trim()
            $entry.lastCommit = (Invoke-GitReadOnly -Repo $repoPath -GitArgs 'log -1 --format=%cI' | Out-String).Trim()
            $remotes = @(Invoke-GitReadOnly -Repo $repoPath -GitArgs 'remote -v')
            $hosts = @()
            foreach ($r in $remotes) {
                $parts = ([string]$r) -split '\s+'
                if ($parts.Count -ge 2) { $hosts += (Hide-Remote $parts[1]) }
            }
            $entry.remoteHost = @($hosts | Where-Object { $_ } | Select-Object -Unique)
            if ($detailed -lt 80) {
                $statusArgs = 'status --porcelain --untracked-files=normal'
                if ($entry.profileWorktree) { $statusArgs = 'status --porcelain -uno' }
                $statusLines = @(Invoke-GitReadOnly -Repo $repoPath -GitArgs $statusArgs)
                $mod = 0
                $untracked = 0
                $sample = @()
                foreach ($s in $statusLines) {
                    $text = [string]$s
                    if ($text.Length -lt 4) { continue }
                    if ($text.StartsWith('??')) { $untracked++ } else { $mod++ }
                    if ($sample.Count -lt 20) {
                        $rel = $text.Substring(3).Trim()
                        if ($rel -match '(?i)(^|[\\/])(\.env|id_rsa|.*\.(pfx|pem|key|kdbx)$)') {
                            $sample += ($text.Substring(0, 2) + ' [arquivo sensivel]')
                        } else {
                            $sample += $text
                        }
                    }
                }
                $entry.stagedOrModified = $mod
                $entry.untracked = $(if ($entry.profileWorktree) { $null } else { $untracked })
                $entry.statusSample = $sample
                if ($entry.profileWorktree) {
                    $entry.note = 'Worktree e o perfil do usuario. Arquivos nao rastreados nao foram enumerados para evitar varrer o perfil inteiro como lixo do Git.'
                }
                $tracked = @(Invoke-GitReadOnly -Repo $repoPath -GitArgs 'ls-files')
                $entry.trackedFiles = $tracked.Count
                $detailed++
            } else {
                $entry.note = 'Status detalhado omitido depois de 80 repositorios; tamanho e caminho permanecem registrados.'
            }
        } catch {
            $entry.error = $_.Exception.Message
        }
    }
    $gitOut += $entry
}
Write-JsonFile (Join-Path $scanDir 'repositories.json') @($gitOut)
Write-Log ("Repositorios registrados: {0}" -f $gitOut.Count)

$limitations = @(
    'Datas de ultimo acesso nao foram usadas como prova de abandono.',
    'Totais de diretorio somam o tamanho logico dos arquivos legiveis. O tamanho alocado exato foi consultado para arquivos grandes, esparsos, compactados ou de nuvem.',
    'Hard links podem fazer a soma logica contar o mesmo conteudo mais de uma vez. A verificacao de hard link fica restrita aos grupos de duplicidade.',
    'Juncoes, symlinks e outros reparse points foram ignorados e contabilizados a parte.',
    'Conteudo de credenciais, chaves, certificados privados e arquivos .env nao foi lido.',
    'Docker nao foi alterado. Se o daemon estiver parado, a lista de imagens nao esta disponivel; apenas arquivos visiveis no disco.',
    'WSL e discos virtuais nao devem ser movidos manualmente.',
    'Ha um unico volume fixo (C:). Criar ARCHIVE_FOR_GOOGLE_DRIVE neste volume nao libera espaco.'
)
if ($cloud.googleDriveFs) {
    $limitations += 'Google DriveFS detectado. Arquivos sob demanda ou placeholders nao entram como candidatos comuns.'
}

Write-JsonFile (Join-Path $scanDir 'limitations.json') $limitations
Update-State 'scan-complete' @{ limitations = $limitations; currentRoot = $null }
Write-Log 'Varredura somente leitura concluida. Nenhuma movimentacao foi executada.'
