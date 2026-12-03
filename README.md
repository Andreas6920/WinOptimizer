<div align="center">

<img src="assets/winoptimizer_logo.png" width="500" alt="WinOptimizer — Clean, Setup, Automate" />

# WinOptimizer

### Remove Windows bloat, improve privacy and simplify Windows

<br/>

[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4?style=for-the-badge&logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![Shell](https://img.shields.io/badge/shell-Windows%20PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](https://learn.microsoft.com/powershell/)

<br/>

<div align="left">

<h2 align="center">Open the tool in one PowerShell command</h2>

<br/>

```powershell
irm https://git.io/JzrB5 | iex; Start-WinOptimizer
```


<br/>
<h3 align="center">...Or just pick what you need 👇</h3>

Remove Microsoft Bloatware: Apps & Features, startup services, scheduled tasks and printers

```powershell
irm https://git.io/JzrB5 | iex; Start-WinAntiBloat -AllBloatware
```

Remove Microsoft Tracking: Disable tracking and data collection

```powershell
irm https://git.io/JzrB5 | iex; Start-WinSecurity -SetPrivacySettings
```

Simplify Taskbar: Unpin everything - apps, features etc.

```powershell
irm https://git.io/JzrB5 | iex; Start-WinAntiBloat -CleanTaskbar; Start-WinSettings -AlignTaskbarLeft
```

Simplify Start Menu: Unpin everything - apps, features etc.

```powershell
irm https://git.io/JzrB5 | iex; Start-WinAntiBloat -CleanStartMenu
```

Install Office: Word, Excel, PowerPoint, Outlook, and OneNote (Edition: 2016 Retail) 

```powershell
irm https://git.io/JzrB5 | iex; Install-App -Name "Office"
```

Install Program Suite: Chrome, VLC, 7Zip

```powershell
irm https://git.io/JzrB5 | iex; Install-App -Name "Chrome, VLC, 7zip"
```

Optimize Clock: Show seconds and use a 24-hour clock on the taskbar

```powershell
irm https://git.io/JzrB5 | iex; Start-WinSettings -FixClock
```
</div>

</div>

---
