<div align="center">

<img src="assets/winoptimizer_logo.png" width="500" alt="WinOptimizer — Clean, Setup, Automate" />

# WinOptimizer

### Remove bloat, improve privacy and simplify your setup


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

<p align="center">
  <img src="assets/winoptimizer-quick-start.gif" width="800" alt="WinOptimizer quick start demo" />
</p>

<h3 align="center">...Or just pick what you need 👇</h3>
<br/>

<b>Remove Microsoft Bloatware:</b> Apps & Features, startup services, scheduled tasks and printers

```powershell
irm https://git.io/JzrB5 | iex; Start-WinAntiBloat -AllBloatware
```

<b>Remove Microsoft Tracking:</b> Disable tracking and data collection

```powershell
irm https://git.io/JzrB5 | iex; Start-WinSecurity -SetPrivacySettings
```

<b>Simplify Taskbar:</b> Unpin everything - apps, features etc.

```powershell
irm https://git.io/JzrB5 | iex; Start-WinAntiBloat -CleanTaskbar; Start-WinSettings -AlignTaskbarLeft
```

<b>Simplify Start Menu:</b> Unpin everything - apps, features etc.

```powershell
irm https://git.io/JzrB5 | iex; Start-WinAntiBloat -CleanStartMenu
```

<b>Install Office:</b> Word, Excel, PowerPoint, Outlook, and OneNote (Edition: 2016 Retail) 

```powershell
irm https://git.io/JzrB5 | iex; Install-App -Name "Office"
```

<b>Install Program Suite:</b> Chrome, VLC, 7Zip

```powershell
irm https://git.io/JzrB5 | iex; Install-App -Name "Chrome, VLC, 7zip"
```

<b>Optimize Clock:</b> Show seconds and use a 24-hour clock on the taskbar

```powershell
irm https://git.io/JzrB5 | iex; Start-WinSettings -FixClock
```
</div>

</div>

---
