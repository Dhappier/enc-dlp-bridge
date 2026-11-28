# encoding=utf-8
<#
.SYNOPSIS
    为「文档透明加密」电脑生成可上传的明文副本，并自动校验。

.DESCRIPTION
    背景：本机装有 TSD/TEC 文档透明加密客户端，.py/.cpp/.doc 等受控扩展名
    在绝大多数目录都会被加密，浏览器（未授权进程）读到的就是密文，因此
    上传到平台后是乱码。实测只有 %TEMP% 与 C:\Windows\Temp 属于策略排除目录。

    本脚本把任意源目录「转换」成一份明文副本放到 $env:TEMP\上传中转\<名称>，
    你把这个目录上传即可；用完用 -Clean 清理。

.PARAMETER Source
    要转换的源目录（原始文件，可以是加密的）。

.PARAMETER Name
    中转目录名，默认取源目录名。

.PARAMETER Clean
    清理中转目录（可配合 -Name 只删一个，不带则删全部）。

.EXAMPLE
    .\stage-plaintext.ps1 -Source "D:\项目\算法"
    # 生成 C:\Users\<你>\AppData\Local\Temp\上传中转\算法，并输出校验结果

.EXAMPLE
    .\stage-plaintext.ps1 -Clean
    # 删除整个中转根目录
#>
[CmdletBinding(DefaultParameterSetName = 'Stage')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Stage', Position = 0)]
    [string]$Source,

    [Parameter(ParameterSetName = 'Stage')]
    [Parameter(ParameterSetName = 'Clean')]
    [string]$Name,

    [Parameter(ParameterSetName = 'Stage')]
    [string]$Report,

    [Parameter(ParameterSetName = 'Stage')]
    [string]$Dest,

    [Parameter(Mandatory = $true, ParameterSetName = 'Clean')]
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP '上传中转'

function Write-Head($text) { Write-Host ""; Write-Host "== $text ==" -ForegroundColor Cyan }

# ---------- 清理模式 ----------
if ($Clean) {
    $target = if ($Name) { Join-Path $root $Name } else { $root }
    if (Test-Path $target) {
        Remove-Item $target -Recurse -Force
        Write-Host "已删除: $target" -ForegroundColor Green
    }
    else {
        Write-Host "不存在，无需清理: $target" -ForegroundColor Yellow
    }
    if ($Name) {
        $mf = Join-Path $root ("_manifest_{0}.json" -f $Name)
        if (Test-Path $mf) { Remove-Item $mf -Force; Write-Host "已删除清单: $mf" -ForegroundColor Green }
    }
    return
}

# ---------- 安全校验 ----------
if (-not $root.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)) {
    throw "内部错误：中转目录不在 TEMP 下"
}
if (-not (Test-Path $Source)) { throw "源目录不存在: $Source" }

$srcFull = (Resolve-Path $Source).Path.TrimEnd('\')
if (-not $Name) { $Name = Split-Path $srcFull -Leaf }
$dest = if ($Dest) { [IO.Path]::GetFullPath($Dest) } else { Join-Path $root $Name }
if ($Dest -and -not $dest.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)) {
    throw "输出目录必须在 TEMP 下（只有 TEMP 不受加密策略覆盖）: $dest"
}
$manifest = Join-Path $root ("_manifest_{0}.json" -f $Name)

Write-Head '明文中转工具'
Write-Host "源目录 : $srcFull"
Write-Host "中转目录: $dest"

# 每次重新生成，避免混入上次残留
if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
New-Item -ItemType Directory -Path $root -Force | Out-Null

# ---------- 1) python 读明文 + 写 .bin ----------
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command py -ErrorAction SilentlyContinue).Source }
if (-not $py) { throw "未找到 python，请先安装或在 PATH 中提供" }

$helper = Join-Path $PSScriptRoot 'stage_plaintext.py'
if (-not (Test-Path $helper)) { throw "缺少辅助脚本: $helper" }

Write-Head '第 1 步：读取明文并另存为 .safe'
& $py $helper --src $srcFull --dst $dest --manifest $manifest
if ($LASTEXITCODE -ne 0) { throw "python 暂存失败（exit=$LASTEXITCODE）" }

# ---------- 2) PowerShell 改名 .safe -> 原名（只动元数据，不触发加密） ----------
Write-Head '第 2 步：改回原扩展名'
$m0 = Get-Content $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($it in $m0.items) {
    if (Test-Path $it.final) { Remove-Item $it.final -Force }
    Move-Item $it.bin $it.final -Force
}
Start-Sleep -Milliseconds 800

# ---------- 3) 校验：哈希一致 + 无加密头 ----------
Write-Head '第 3 步：校验'
$data = Get-Content $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
$rows = @(); $bad = 0
foreach ($it in $data.items) {
    $ok = $true; $why = 'OK'
    if (-not (Test-Path $it.final)) { $ok = $false; $why = '缺失' }
    else {
        $h = (Get-FileHash -Path $it.final -Algorithm SHA256).Hash.ToLower()
        if ($h -ne $it.sha256.ToLower()) { $ok = $false; $why = '哈希不一致' }
        $bytes = [System.IO.File]::ReadAllBytes($it.final)
        $head = [System.Text.Encoding]::ASCII.GetString($bytes, 0, [Math]::Min(16, $bytes.Length))
        if ($head -like '*TSD*') { $ok = $false; $why = '仍是密文' }
    }
    if (-not $ok) { $bad++ }
    $rows += [pscustomobject]@{
        rel    = $it.rel
        sizeKB = [math]::Round($it.size / 1KB, 1)
        ok     = $ok
        why    = $why
    }
}
$rows |
    Select-Object @{n = '文件'; e = { $_.rel } },
                  @{n = '大小KB'; e = { $_.sizeKB } },
                  @{n = '状态'; e = { if ($_.ok) { '明文 OK' } else { $_.why } } } |
    Format-Table -AutoSize | Out-String -Width 200 | Write-Host

if ($Report) {
    [pscustomobject]@{
        ok      = ($bad -eq 0)
        dest    = $dest
        name    = $Name
        total   = $rows.Count
        failed  = $bad
        items   = $rows
        skipped = $data.skipped
    } | ConvertTo-Json -Depth 5 | Set-Content -Path $Report -Encoding UTF8
}

if ($data.skipped.Count -gt 0) {
    Write-Host "跳过 $($data.skipped.Count) 个文件（被占用/无权限）：" -ForegroundColor Yellow
    $data.skipped | ForEach-Object { Write-Host ("  " + $_.file + "  ->  " + $_.error) }
}

Write-Head '结果'
if ($bad -eq 0) {
    Write-Host "全部 $($rows.Count) 个文件已转为明文，可以直接上传：" -ForegroundColor Green
    Write-Host "  $dest" -ForegroundColor Green
    Write-Host ""
    Write-Host "上传方式：平台里选文件夹时按 Ctrl+L 粘贴上面的路径。" -ForegroundColor Gray
    Write-Host "用完清理：.\stage-plaintext.ps1 -Clean -Name `"$Name`"" -ForegroundColor Yellow
    exit 0
}
else {
    Write-Host "有 $bad 个文件校验失败，先别上传，把上面表格发出来排查。" -ForegroundColor Red
    exit 1
}
