$RepositoryRoot = 'https://raw.githubusercontent.com/Andreas6920/WinOptimizer/main'
$InstallRoot = Join-Path $env:TEMP 'WinOptimizer'
# Keep the repository's relative layout so the module can load its scripts and banner.
$FilesToDownload = @(
    'functions/WinOptimizer.psm1',
    'scripts/Start-WinAntiBloat.ps1',
    'scripts/Start-WinSecurity.ps1',
    'scripts/Start-WinSettings.ps1',
    'scripts/Install-App.ps1',
    'assets/ascii-winoptimizer.txt'
)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

foreach ($RelativePath in $FilesToDownload) {
    $DestinationPath = Join-Path $InstallRoot ($RelativePath -replace '/', '\')
    $DestinationDirectory = Split-Path -Path $DestinationPath -Parent
    if (-not (Test-Path -LiteralPath $DestinationDirectory -PathType Container)) {New-Item -ItemType Directory -Path $DestinationDirectory -Force -ErrorAction Stop | Out-Null}

    $FileUrl = "$RepositoryRoot/$RelativePath"
    Invoke-WebRequest -Uri $FileUrl -OutFile $DestinationPath -UseBasicParsing -ErrorAction Stop
}

$ModulePath = Join-Path $InstallRoot 'functions\WinOptimizer.psm1'
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop
Import-Module -Name $ModulePath -Global -Force -ErrorAction Stop




<#

Profiles:
    [ 1 ] Full Profile 1 // Default user without Office2016
    [ 2 ] Full Profile 2 // Default user with Office2016
    [ 3 ] Full Profile 3 // Office Profile
    [ 4 ] Full Profile 4 // Technical Profile  
    
    [ 10 ] Remove Windows Bloatware
    [ 11 ] Explorer - Enable Windows Dark Mode
    [ 12 ] Explorer - Show file extensions
    [ 13 ] Explorer - Show hidden files
    [ 14 ] Explorer - Change to "This PC"
    [ 15 ] Explorer - Enable full context Left-Click menu.
    [ 16 ] Start Menu - Remove pinned items
    [ 17 ] Taskbar - Remove pinned items
    [ 18 ] Taskbar - Move Taskbar to the left side
    [ 19 ] Taskbar - show seconds in System Tray Clock 
    [ 20 ] Desktop - Remove everything from desktop
    [ 21 ] Desktop - Remove the 'Learn about this picture'
    [ 22 ] Lock screen - Disable LockScreen ScreenSaver to prevent missing first character.
    [ 23 ] Lock screen - Disable 'Fun facts, tips, tricks, and more' on lock screen
    [ 24 ] Disable automatic setup of network connected devices and printers.
    [ 25 ] Install Chrome, VLC, 7-Zip, Adobe Reader
    [ 26 ] Install Chrome, VLC, 7-Zip, Adobe Reader + Office 2016
    [ 27 ] Install Office 2016
    [ 28 ] Activate Windows
    [ 29 ] Activate Office


#>