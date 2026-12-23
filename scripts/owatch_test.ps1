# Tests owatch.ps1 against releases made up here, which stand-ins for
# PowerShell's web cmdlets serve, so it needs no network. It installs to the
# real folder and PATH, as owatch.ps1 does, so it runs only where owatch is not
# installed, as administrator.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'The stand-ins are found in place of the cmdlets')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingInvokeExpression', '', Justification = 'Users run owatch.ps1 this way')]
param()

$ErrorActionPreference = 'Stop'

$script = Join-Path $PSScriptRoot 'owatch.ps1'
$dir = Join-Path $env:ProgramFiles 'orkowatch'
$bin = Join-Path $dir 'owatch.exe'
$asset = 'owatch_windows_amd64.exe'
$work = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
$testReleases = Join-Path $work 'releases'
$failures = New-Object Collections.Generic.List[string]

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'This test installs owatch: run it as administrator.' }
if (Test-Path -LiteralPath $dir) { throw "$dir exists, and this test would replace it: run it where owatch is not installed." }

function Get-MachinePath {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
    try { return "$($key.GetValueKind('Path')) $($key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'))" }
    finally { $key.Close() }
}

# owatch.ps1, run from here, calls these in place of the cmdlets, since a
# function is found first.
function Invoke-RestMethod {
    if (-not $testList) { throw 'no list' }
    return $testList
}
function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
    $null = $UseBasicParsing
    $from = Join-Path $testReleases ($Uri -replace '^https://github.com/papa0four/orkowatch/releases/download/')
    if (-not (Test-Path -LiteralPath $from)) { throw '404' }
    Copy-Item -LiteralPath $from -Destination $OutFile
}

# New-Program compiles a program that prints Says and exits with Status, or,
# given an argument "wait", waits for its input to end.
function New-Program {
    param([string]$Path, [string]$Says, [int]$Status = 0)
    $source = Join-Path $work 'program.cs'
    Set-Content -LiteralPath $source -Value "class P { static int Main(string[] a) { if (a.Length > 0 && a[0] == `"wait`") System.Console.In.ReadToEnd(); System.Console.WriteLine(`"$Says`"); return $Status; } }"
    $said = & "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo "/out:$Path" $source
    if ($LASTEXITCODE) { throw "csc: $said" }
}

function Set-Sum {
    param([string]$Version)
    $folder = Join-Path $testReleases $Version
    Set-Content -LiteralPath (Join-Path $folder 'checksums.txt') -Value "$((Get-FileHash (Join-Path $folder $asset)).Hash.ToLowerInvariant())  $asset"
}

function Add-Release {
    param([string]$Version, [bool]$Prerelease)
    $folder = Join-Path $testReleases $Version
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    New-Program (Join-Path $folder $asset) "owatch version $Version"
    Set-Sum $Version
    $script:testList += [pscustomobject]@{ tag_name = $Version; prerelease = $Prerelease }
}

# Invoke-Script runs owatch.ps1 and keeps what it said and what it threw.
function Invoke-Script {
    param([string]$Action)
    $script:thrown = ''
    try { $script:said = & $script $Action 6>&1 | Out-String }
    catch { $script:thrown = "$_" }
}

function Assert-That {
    param([bool]$Holds, [string]$What)
    if (-not $Holds) { $failures.Add("${What}: said '$script:said', threw '$script:thrown'") }
}

function Assert-Installed {
    param([string]$Version, [string]$What)
    $stated = if (Test-Path -LiteralPath $bin) { & $bin --version } else { 'nothing' }
    Assert-That ($stated -eq "owatch version $Version") "$What leaves $stated, not $Version"
    Assert-That (-not (Test-Path (Join-Path $dir 'owatch.new.exe'))) "$What leaves its download"
}

$pathBefore = Get-MachinePath
$sessionPathBefore = $env:Path
$testList = @()
New-Item -ItemType Directory -Path $testReleases | Out-Null
try {
    Invoke-Script install
    Assert-That ($thrown -match 'could not be read') 'no list of releases'
    Assert-That (-not (Test-Path -LiteralPath $dir)) 'no list of releases leaves no folder'

    Add-Release 'v0.1.0-beta.2' $true
    Add-Release 'v0.1.0-beta.10' $true
    Add-Release 'v0.1.0-beta.9' $true
    Invoke-Script update
    Assert-That ($thrown -match 'not installed') 'update with none installed'

    Invoke-Script install
    Assert-That (-not $thrown) 'install'
    Assert-Installed 'v0.1.0-beta.10' 'install'
    Assert-That ((Get-MachinePath) -ceq "$pathBefore;$dir") 'install adds one entry to the PATH and changes no other'
    Assert-That ((Get-Command owatch).Source -eq $bin) 'this session finds owatch'
    # Only the system, its installer, and administrators may write the binary.
    $writers = (Get-Acl -LiteralPath $bin).Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write, Delete, ChangePermissions, TakeOwnership')
    } | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } |
    Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' -and $_ -notlike 'S-1-5-80-*' }
    Assert-That (-not $writers) "the binary can be written by $writers"

    Invoke-Script update
    Assert-That ($said -match 'nothing to do') 'update with nothing newer'
    Assert-That ((Get-MachinePath) -ceq "$pathBefore;$dir") 'update adds no second entry to the PATH'

    Add-Release 'v0.1.0' $false
    Add-Release 'v0.2.0-beta.1' $true
    $running = New-Object Diagnostics.ProcessStartInfo $bin, 'wait'
    $running.UseShellExecute = $false
    $running.RedirectStandardInput = $true
    $process = [Diagnostics.Process]::Start($running)
    Invoke-Script update
    Assert-That ($thrown -match 'close every running owatch') 'update of a running owatch'
    $process.StandardInput.Close()
    $process.WaitForExit()
    Assert-Installed 'v0.1.0-beta.10' 'update of a running owatch'

    Invoke-Script update
    Assert-Installed 'v0.1.0' 'update to the newest stable release'

    $testList = @()
    Add-Release 'v0.0.9' $false
    Invoke-Script update
    Assert-Installed 'v0.1.0' 'update to an older release'

    $testList = @()
    Add-Release 'v0.3.0' $false
    $latest = Join-Path $testReleases 'v0.3.0'
    [IO.File]::AppendAllText((Join-Path $latest $asset), 'changed')
    Invoke-Script update
    Assert-That ($thrown -match 'SHA-256') 'a tampered download'
    Assert-Installed 'v0.1.0' 'a tampered download'

    Remove-Item -LiteralPath (Join-Path $latest 'checksums.txt')
    Invoke-Script update
    Assert-That ($thrown -match 'checksums of v0.3.0 could not be downloaded') 'no checksums'
    Assert-Installed 'v0.1.0' 'no checksums'

    Set-Content -LiteralPath (Join-Path $latest 'checksums.txt') -Value '0000  another_file'
    Invoke-Script update
    Assert-That ($thrown -match "no line for $asset") 'no line for the asset'
    Assert-Installed 'v0.1.0' 'no line for the asset'

    Set-Content -LiteralPath (Join-Path $latest $asset) -Value 'not a program'
    Set-Sum 'v0.3.0'
    Invoke-Script update
    Assert-That ($thrown -match 'does not run here') 'a download that does not run'
    Assert-Installed 'v0.1.0' 'a download that does not run'

    New-Program $bin 'owatch version 28156da'
    Invoke-Script update
    Assert-That ($thrown -match "developer's build") "a developer's build"

    Invoke-Script uninstall
    Assert-That (-not $thrown) 'uninstall'
    Assert-That (-not (Test-Path -LiteralPath $dir)) 'uninstall removes its folder'
    Assert-That ((Get-MachinePath) -ceq $pathBefore) 'uninstall leaves the PATH as it was'
    Invoke-Script uninstall
    Assert-That ($said -match 'nothing to do') 'uninstall with none installed'

    Invoke-Script remove
    Assert-That ($thrown -match 'not an action') 'an unknown action'

    # As a user runs it, as text in a session of their own.
    Add-Release 'v0.4.0' $false
    Get-Content -LiteralPath $script -Raw | Invoke-Expression 6>$null
    Assert-Installed 'v0.4.0' 'install by Invoke-Expression'
    & ([scriptblock]::Create((Get-Content -LiteralPath $script -Raw))) uninstall 6>$null
    Assert-That (-not (Test-Path -LiteralPath $dir)) 'uninstall by a script block'
    Assert-That ((Get-MachinePath) -ceq $pathBefore) 'uninstall by a script block leaves the PATH as it was'
}
finally {
    if ((Test-Path -LiteralPath $dir) -or (Get-MachinePath) -cne $pathBefore) { & $script uninstall 6>$null }
    $env:Path = $sessionPathBefore
    Remove-Item -LiteralPath $work -Recurse -Force
}

if ($failures.Count) { throw "owatch.ps1 fails:`n$($failures -join "`n")" }
Write-Host "owatch.ps1 passes in PowerShell $($PSVersionTable.PSVersion)"
