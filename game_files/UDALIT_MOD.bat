@echo off
rem Removes the mod completely (files go to the Recycle Bin). Put next to NSUNSC.exe and double-click. /y = no question.
chcp 65001 >nul
title Storm Connections - UDALIT MOD
set "UM_FILE=%~f0"
set "UM_ARG=%~1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t=[IO.File]::ReadAllText($env:UM_FILE,[Text.Encoding]::UTF8); & ([ScriptBlock]::Create($t.Substring($t.LastIndexOf('#PS-START#'))))"
set "UM_RC=%ERRORLEVEL%"
if /i not "%UM_ARG%"=="/y" pause
if not "%UM_RC%"=="0" exit /b %UM_RC%
(goto) 2>nul & del "%~f0"
exit /b 0
#PS-START#
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
Add-Type -AssemblyName Microsoft.VisualBasic
$game = Split-Path -Parent $env:UM_FILE
$script:failed = @()

function Get-ModPath([string]$rel) { Join-Path $game $rel }
function Remove-ToBin([string]$rel) {
    $p = Get-ModPath $rel
    if (-not (Test-Path -LiteralPath $p)) { return }
    try {
        if (Test-Path -LiteralPath $p -PathType Container) {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p, 'OnlyErrorDialogs', 'SendToRecycleBin')
        } else {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p, 'OnlyErrorDialogs', 'SendToRecycleBin')
        }
        Write-Host "  удалено: $rel"
    } catch { $script:failed += $rel }
}
function Remove-IfEmpty([string]$rel) {
    $p = Get-ModPath $rel
    if ((Test-Path -LiteralPath $p) -and -not (Get-ChildItem -LiteralPath $p -Force)) { Remove-Item -LiteralPath $p -Force }
}

if (-not (Test-Path -LiteralPath (Get-ModPath 'NSUNSC.exe'))) {
    Write-Host 'Этот файл должен лежать в папке игры, рядом с NSUNSC.exe. Ничего не удалено.' -ForegroundColor Red
    exit 1
}
if (Get-Process -Name 'NSUNSC' -ErrorAction SilentlyContinue) {
    Write-Host 'Игра запущена. Закрой её и запусти этот файл ещё раз. Ничего не удалено.' -ForegroundColor Red
    exit 1
}

if ($env:UM_ARG -ne '/y') {
    Write-Host 'ПОЛНОЕ УДАЛЕНИЕ МОДА' -ForegroundColor Yellow
    Write-Host ''
    Write-Host 'Будут удалены: мод (d3dcompiler_47.dll), его настройки и лог, Некрос,'
    Write-Host 'папки mods и mod_overlay целиком (вместе с тем, что ты положил туда сам).'
    Write-Host 'Файлы попадут в Корзину. Сама игра и сохранения не удаляются.'
    Write-Host ''
    Write-Host 'Если Некрос стоит в твоей сохранённой команде, сначала зайди в игру и поменяй его.' -ForegroundColor Yellow
    Write-Host ''
    if ((Read-Host 'Напиши ДА и нажми Enter, чтобы удалить мод') -notmatch '^\s*(да|yes|y|д)\s*$') {
        Write-Host 'Отменено. Ничего не удалено.'
        exit 1
    }
}

# 1. The icon list belongs to the game: put the original back (unless the game itself has replaced the file since).
$gfx = 'data\ui\flash\OTHER\charicon_s\charicon_s.gfx'
$gfxPath = Get-ModPath $gfx
$needSteamCheck = $false
$listed = ''
$listPath = Get-ModPath 'mod_update_files.txt'
if (Test-Path -LiteralPath $listPath) {
    foreach ($line in [IO.File]::ReadAllLines($listPath)) {
        if ($line -match '^([0-9a-f]{64}) (.+)$' -and $Matches[2] -eq $gfx.Replace('\', '/')) { $listed = $Matches[1] }
    }
}
$hasNekros = Test-Path -LiteralPath (Get-ModPath 'data\patch\171\sound.cpk')
$orig = @("$gfx.orig", 'nekros_x001_backup\charicon_s.gfx') | Where-Object { Test-Path -LiteralPath (Get-ModPath $_) } | Select-Object -First 1
$changedByGame = $listed -and (Test-Path -LiteralPath $gfxPath) -and ((Get-FileHash -LiteralPath $gfxPath).Hash.ToLower() -ne $listed)
if ($changedByGame) {
    Write-Host '  список иконок уже от самой игры, не трогаю'
} elseif ($orig) {
    try { Copy-Item -LiteralPath (Get-ModPath $orig) -Destination $gfxPath -Force; Write-Host '  возвращён список иконок игры' }
    catch { $script:failed += $gfx }
} elseif ($hasNekros -or $listed) { $needSteamCheck = $true }
if ($script:failed -notcontains $gfx) { Remove-ToBin "$gfx.orig" }
foreach ($ext in '.pending', '.download') { Remove-ToBin "$gfx$ext" }

# 2. Nekros.
Remove-ToBin 'data\patch\171'
Remove-IfEmpty 'data\patch'

# 3. The DLL. If the Microsoft original was kept next to it, it gets its name back; otherwise Windows uses its own copy.
$dll = 'd3dcompiler_47.dll'
$isMicrosoft = { param($p) (Test-Path -LiteralPath $p) -and ((Get-Item -LiteralPath $p).VersionInfo.CompanyName -like 'Microsoft*') }
if (-not (& $isMicrosoft (Get-ModPath $dll))) { Remove-ToBin $dll }
if (-not (Test-Path -LiteralPath (Get-ModPath $dll))) {
    foreach ($name in "$dll.bak", 'd3dcompiler_47_original.dll', 'd3dcompiler_47_o.dll', 'd3dcompiler_47o.dll') {
        if (& $isMicrosoft (Get-ModPath $name)) {
            try { Move-Item -LiteralPath (Get-ModPath $name) -Destination (Get-ModPath $dll); Write-Host "  возвращён файл игры: $dll" }
            catch { $script:failed += $name }
            break
        }
    }
}
foreach ($ext in '.old', '.new', '.bad') { Remove-ToBin "$dll$ext" }

# 4. Settings, logs, folders of the mod.
foreach ($rel in 'mods', 'mod_overlay', 'netcode_config.ini', 'storm_netcode.log', 'mod_update_state.ini', 'mod_update_files.txt',
                 'mod_dump_filter.txt', 'mod_drain.txt', 'd3dcompiler_47.dll.sha256') { Remove-ToBin $rel }

# 5. Texts from the ZIP, only if they really belong to the mod.
foreach ($rel in 'README.md', 'CHANGELOG.md', 'LICENSE', 'NOTICE.md') {
    $p = Get-ModPath $rel
    if ((Test-Path -LiteralPath $p) -and ([IO.File]::ReadAllText($p) -match 'Storm.Connections|FileMod|StormNetcode')) { Remove-ToBin $rel }
}

Write-Host ''
$left = @(Get-ChildItem -LiteralPath $game -Force | Where-Object { $_.Name -like 'mod_dump*' -or $_.Name -like 'netcode_config*' -or $_.Name -like 'mods_*' -or $_.Name -like 'nekros_*' })
if ($left.Count) {
    Write-Host 'Не тронуто (копии и записи, сделанные вручную; игре не мешают, можно удалить самому):'
    $left | ForEach-Object { Write-Host "  $($_.Name)" }
    Write-Host ''
}
if ($script:failed.Count) {
    Write-Host 'НЕ УДАЛОСЬ удалить или вернуть:' -ForegroundColor Red
    $script:failed | ForEach-Object { Write-Host "  $_" }
    Write-Host 'Закрой игру и Steam и запусти этот файл ещё раз (правой кнопкой - Запуск от имени администратора).'
    exit 1
}
Write-Host 'ГОТОВО: мод удалён.' -ForegroundColor Green
if ($needSteamCheck) {
    Write-Host 'Копии исходного списка иконок нет. Чтобы вернуть его: Steam - правой кнопкой по игре - Свойства -' -ForegroundColor Yellow
    Write-Host 'Установленные файлы - Проверить целостность файлов игры.' -ForegroundColor Yellow
}
exit 0
