# Installs, updates, or uninstalls a released owatch on Windows, from a
# terminal run as administrator:
#
#   owatch.ps1 [install | update | uninstall]
#
# It asks nothing: the action named is the consent. It runs in Windows
# PowerShell 5.1 and in PowerShell 7.
param([string]$Action = 'install')

# The script is also run as text in the user's own session, by
# Invoke-Expression. What it defines stays in this block, and it stops by
# throwing, since exit would close the user's terminal.
& {
    param([string]$Action)

    Set-StrictMode -Version 3
    $ErrorActionPreference = 'Stop'
    # Windows PowerShell downloads many times slower while it draws progress.
    $ProgressPreference = 'SilentlyContinue'

    $repo = 'papa0four/orkowatch'
    # A 32-bit PowerShell is given the 32-bit Program Files as ProgramFiles.
    $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    # Administrators alone can write here, and a file made here takes that
    # from the folder.
    $dir = Join-Path $programFiles 'orkowatch'
    $bin = Join-Path $dir 'owatch.exe'
    # A download is checked and run here before it takes the place of an
    # installed owatch.
    $staged = Join-Path $dir 'owatch.new.exe'
    $environmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

    function Assert-Administrator {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal $identity
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Run this from a terminal opened with "Run as administrator".'
        }
    }

    # Enable-Tls12 lets the PowerShell of Windows Server 2016 reach GitHub,
    # which takes nothing older. Zero leaves the choice to Windows.
    function Enable-Tls12 {
        $protocols = [Net.ServicePointManager]::SecurityProtocol
        if ([int]$protocols -ne 0) {
            [Net.ServicePointManager]::SecurityProtocol = $protocols -bor [Net.SecurityProtocolType]::Tls12
        }
    }

    function Get-AssetName {
        $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        return "owatch_windows_$($arch.ToLowerInvariant()).exe"
    }

    # Test-Higher reports whether version A is above version B, by the
    # precedence Semantic Versioning gives them.
    function Test-Higher {
        param([string]$A, [string]$B)
        $coreA, $preA = ($A -replace '^v' -replace '\+.*') -split '-', 2
        $coreB, $preB = ($B -replace '^v' -replace '\+.*') -split '-', 2
        if ([version]$coreA -ne [version]$coreB) { return [version]$coreA -gt [version]$coreB }
        if (-not $preA -or -not $preB) { return (-not $preA) -and [bool]$preB }
        $partsA = $preA -split '\.'
        $partsB = $preB -split '\.'
        for ($i = 0; $i -lt [Math]::Min($partsA.Count, $partsB.Count); $i++) {
            $x = $partsA[$i]
            $y = $partsB[$i]
            if ($x -ceq $y) { continue }
            $numberX = $x -match '^\d+$'
            $numberY = $y -match '^\d+$'
            if ($numberX -and $numberY) { return [long]$x -gt [long]$y }
            if ($numberX -or $numberY) { return $numberY }
            return [string]::CompareOrdinal($x, $y) -gt 0
        }
        return $partsA.Count -gt $partsB.Count
    }

    # Get-LatestRelease is the newest stable release, or the newest
    # pre-release while there is no stable one. GitHub's own "latest" leaves
    # out pre-releases.
    function Get-LatestRelease {
        try {
            $releases = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases?per_page=100" -UseBasicParsing
        }
        catch {
            throw "GitHub's list of releases could not be read; check the connection and try again. $_"
        }
        $named = @($releases | Where-Object { $_.tag_name -match '^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$' })
        $stable = @($named | Where-Object { -not $_.prerelease })
        $candidates = if ($stable.Count) { $stable } else { $named }
        $best = $null
        foreach ($release in $candidates) {
            if (-not $best -or (Test-Higher $release.tag_name $best)) { $best = $release.tag_name }
        }
        if (-not $best) { throw 'GitHub lists no release of owatch.' }
        return $best
    }

    # Get-StatedVersion is the version the owatch at Path states, or nothing
    # if it does not run.
    function Get-StatedVersion {
        param([string]$Path)
        try {
            $said = & $Path --version | Out-String
        }
        catch {
            return ''
        }
        if ($said -match '(?m)^owatch version (\S+)') { return $Matches[1] }
        return ''
    }

    # Install-Release downloads a release, and puts it in place only when its
    # SHA-256 is the one the release states and it runs.
    function Install-Release {
        param([string]$Version)
        $asset = Get-AssetName
        $from = "https://github.com/$repo/releases/download/$Version"
        $temp = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
        New-Item -ItemType Directory -Path $temp | Out-Null
        try {
            $sums = Join-Path $temp 'checksums.txt'
            try { Invoke-WebRequest -Uri "$from/checksums.txt" -OutFile $sums -UseBasicParsing }
            catch { throw "The checksums of $Version could not be downloaded; nothing was installed. $_" }
            $want = ''
            foreach ($line in Get-Content $sums) {
                $sum, $name = $line -split '\s+', 2
                if ($name -eq $asset) { $want = $sum }
            }
            if (-not $want) { throw "The checksums of $Version have no line for $asset; nothing was installed." }

            Write-Host "Downloading owatch $Version"
            $download = Join-Path $temp $asset
            try { Invoke-WebRequest -Uri "$from/$asset" -OutFile $download -UseBasicParsing }
            catch { throw "$asset could not be downloaded; nothing was installed. $_" }

            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            # A copy takes its access from the folder. A file moved would keep
            # that of the account that downloaded it.
            Copy-Item -LiteralPath $download -Destination $staged -Force
            $got = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
            if ($got -ne $want) { throw "The SHA-256 of $asset is $got, and the release states $want; nothing was installed." }
            if ((Get-StatedVersion $staged) -ne $Version) { throw "The downloaded owatch does not run here as $Version; nothing was installed." }
            try { Move-Item -LiteralPath $staged -Destination $bin -Force }
            catch { throw "$bin could not be replaced; close every running owatch and try again. $_" }
        }
        finally {
            Remove-Item -LiteralPath $temp -Recurse -Force
            if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Force }
            if ((Test-Path -LiteralPath $dir) -and -not (Get-ChildItem -LiteralPath $dir -Force)) { Remove-Item -LiteralPath $dir }
        }
    }

    # Set-MachinePathEntry adds the folder to the machine's PATH or takes it
    # out, and reports whether it changed anything. The PATH is read and
    # written as it is stored, so the variables other entries name are kept.
    function Set-MachinePathEntry {
        param([bool]$Present)
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($environmentKey, $true)
        try {
            $entries = @($key.GetValue('Path', '', 'DoNotExpandEnvironmentNames') -split ';')
            $others = @($entries | Where-Object { $_.TrimEnd('\') -ne $dir })
            if ($Present -eq ($others.Count -ne $entries.Count)) { return $false }
            $wanted = if ($Present) { $entries + $dir } else { $others }
            $key.SetValue('Path', ($wanted -join ';'), $key.GetValueKind('Path'))
        }
        finally {
            $key.Close()
        }
        # Removing a variable that does not exist changes nothing, and has
        # .NET tell running programs that the environment changed, so a
        # terminal opened next has the new PATH.
        [Environment]::SetEnvironmentVariable('OWATCH_PATH_CHANGED', $null, 'User')
        return $true
    }

    function Install-Owatch {
        param([bool]$MustExist)
        $installed = ''
        if (Test-Path -LiteralPath $bin) {
            $installed = Get-StatedVersion $bin
            if (-not $installed) { Write-Host "The owatch at $bin does not run, and is replaced" }
            elseif ($installed -notmatch '^v') { throw "$bin is a developer's build, $installed; remove it first." }
        }
        elseif ($MustExist) {
            throw "owatch is not installed at $bin; run this with install."
        }

        $release = Get-LatestRelease
        if ($installed -and -not (Test-Higher $release $installed)) {
            Write-Host "owatch $installed is installed, and the newest release is ${release}: nothing to do"
        }
        else {
            Install-Release $release
            Write-Host "Installed owatch $release at $bin"
        }
        if (Set-MachinePathEntry $true) {
            $env:Path = "$env:Path;$dir"
            Write-Host "Added $dir to the PATH of this machine"
        }
        Write-Host 'Run: owatch --help'
        Write-Host 'For tab completion, add this line to the file $PROFILE names:'
        Write-Host '  owatch completion powershell | Out-String | Invoke-Expression'
        # Windows runs no profile until the user allows it, and a new terminal
        # would show an error in place of completion.
        if ((Get-ExecutionPolicy) -eq 'Restricted') {
            Write-Host 'PowerShell reads that file only once you allow it to run scripts of your own:'
            Write-Host '  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned'
        }
    }

    function Uninstall-Owatch {
        $removed = $false
        if (Test-Path -LiteralPath $bin) {
            try { Remove-Item -LiteralPath $bin -Force }
            catch { throw "$bin could not be removed; close every running owatch and try again. $_" }
            Write-Host "Removed $bin"
            $removed = $true
        }
        if ((Test-Path -LiteralPath $dir) -and -not (Get-ChildItem -LiteralPath $dir -Force)) { Remove-Item -LiteralPath $dir }
        if (Set-MachinePathEntry $false) {
            $env:Path = @($env:Path -split ';' | Where-Object { $_.TrimEnd('\') -ne $dir }) -join ';'
            Write-Host "Removed $dir from the PATH of this machine"
            $removed = $true
        }
        if (-not $removed) {
            Write-Host "owatch is not installed at ${bin}: nothing to do"
            return
        }
        Write-Host 'Reports you saved are left, and so is the vulnerability data, where any was fetched:'
        Write-Host "  $env:ProgramData\owatch"
        Write-Host '  AppData\Local\owatch in the profile of each account that fetched it'
        Write-Host 'If you added the completion line to $PROFILE, remove it.'
    }

    if ($Action -notin 'install', 'update', 'uninstall') { throw "$Action is not an action: install, update, or uninstall." }
    Assert-Administrator
    Enable-Tls12
    switch ($Action) {
        'install' { Install-Owatch $false }
        'update' { Install-Owatch $true }
        'uninstall' { Uninstall-Owatch }
    }
} $Action
