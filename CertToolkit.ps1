#Requires -Version 5.1
<#
    证书工具箱  GUI  CertToolkit.ps1
    ============================================================
    标签页 1  生成 CSR
        · 选择证书用途 (EKU)、填写主题、配置密钥和 SAN
        · 两种后端:
            certreq   (默认, 仅 Windows) 私钥留在本机密钥容器
            .NET      (可移植) 私钥写成 <名字>-key.pem 文件
    标签页 2  合并 / 拆解
        · 证书文件 + 本机存储私钥   ->  PFX
        · 证书文件 + 私钥文件       ->  PFX
        · 证书文件 + 私钥文件       ->  合并 PEM
        · PFX 文件                  ->  拆解成证书 + 私钥

    兼容: Windows PowerShell 5.1 / PowerShell 7+
    依赖: 同目录 CertHelper.ps1 -> lib\*
#>

param(
    [string]$Language = '',
    [switch]$SelfTest
)

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$ErrorActionPreference = 'Stop'

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }

$helperPath = Join-Path $ScriptDir 'CertHelper.ps1'
if (-not (Test-Path -LiteralPath $helperPath)) {
    [System.Windows.Forms.MessageBox]::Show(
        "CertHelper.ps1 not found next to this script.`r`n缺少 CertHelper.ps1",
        'Certificate Toolkit', 'OK', 'Error') | Out-Null
    exit 1
}
. $helperPath

if ($Language -ne '') { Set-CertLanguage $Language | Out-Null }

# ============================================================
#  外观
# ============================================================
function Get-UiFontName {
    if ((Get-CertLanguage) -eq 'zh') { return 'Microsoft YaHei UI' }
    return 'Segoe UI'
}

function Get-MonoFontName {
    foreach ($n in @('Consolas', 'Cascadia Mono', 'Courier New')) {
        try {
            $f = New-Object System.Drawing.Font($n, 9)
            $f.Dispose()
            return $n
        } catch { }
    }
    return 'Courier New'
}

# ============================================================
#  证书用途 (EKU)
# ============================================================
$script:EkuDefs = @(
    @{ Key = 'eku.client';       Oid = '1.3.6.1.5.5.7.3.2';        Default = $true  },
    @{ Key = 'eku.server';       Oid = '1.3.6.1.5.5.7.3.1';        Default = $false },
    @{ Key = 'eku.code';         Oid = '1.3.6.1.5.5.7.3.3';        Default = $false },
    @{ Key = 'eku.email';        Oid = '1.3.6.1.5.5.7.3.4';        Default = $false },
    @{ Key = 'eku.ipsec.end';    Oid = '1.3.6.1.5.5.7.3.5';        Default = $false },
    @{ Key = 'eku.ipsec.tunnel'; Oid = '1.3.6.1.5.5.7.3.6';        Default = $false },
    @{ Key = 'eku.ipsec.user';   Oid = '1.3.6.1.5.5.7.3.7';        Default = $false },
    @{ Key = 'eku.timestamp';    Oid = '1.3.6.1.5.5.7.3.8';        Default = $false },
    @{ Key = 'eku.ocsp';         Oid = '1.3.6.1.5.5.7.3.9';        Default = $false },
    @{ Key = 'eku.smartcard';    Oid = '1.3.6.1.4.1.311.20.2.2';   Default = $false },
    @{ Key = 'eku.rdp';          Oid = '1.3.6.1.4.1.311.54.1.2';   Default = $false }
)

# 密钥用法 (KeyUsage / 2.5.29.15): 位名与界面文案。
# 与上面的 EKU 是两回事: EKU 说"这张证书能用在什么场合",
# KeyUsage 说"这把私钥允许干什么"。默认一个都不勾 —— 不带该扩展, 交给签发方决定。
#
# ★ 位序表 (Name + Bit) 只在 lib/CertCore.ps1 里定义一份, 这里**不能**再定义同名变量:
#   CertHelper.ps1 是 dot-source 进来的, 所有代码共享同一个 script 作用域,
#   这里再写 $script:KeyUsageDefs 就会把带 Bit 的那份覆盖掉 —— 结果所有位都算成 0,
#   勾"数字签名+密钥加密"生成出来的却是别的位 (2.3.0 开发时踩过)。
$script:KeyUsageNames = @(Get-KeyUsageNameList)

# SAN 类型: 显示文字 -> certreq/内部使用的前缀
$script:SanTypes = @(
    @{ LabelKey = 'csr.san.dns';   Prefix = 'dns'       },
    @{ LabelKey = 'csr.san.ip';    Prefix = 'ipaddress' },
    @{ LabelKey = 'csr.san.email'; Prefix = 'email'     },
    @{ LabelKey = 'csr.san.upn';   Prefix = 'upn'       },
    @{ LabelKey = 'csr.san.url';   Prefix = 'URL'       }
)

$script:SanEntries = New-Object System.Collections.ArrayList
$script:Ctl = @{}
$script:Form = $null
$script:PendingLanguage = $null
$script:OutTouched = $false
$script:SuppressAuto = $false
$script:ModeRadios = @()

# ============================================================
#  主题信息校验
# ============================================================
$script:X500Limits = @{ CN = 64; OU = 64; O = 64; L = 128; S = 128; C = 2; E = 128 }
$script:DnTotalLimit = 256
$script:DnSpecialChars = [ordered]@{
    ',' = 'val.dn.comma'
    '+' = 'val.dn.plus'
    '"' = 'val.dn.quote'
    '\' = 'val.dn.backslash'
    '<' = 'val.dn.angleopen'
    '>' = 'val.dn.angleclose'
    ';' = 'val.dn.semicolon'
}

function Get-SubjectFields {
    return @{
        CN = $script:Ctl.tbCN.Text.Trim()
        O  = $script:Ctl.tbO.Text.Trim()
        OU = $script:Ctl.tbOU.Text.Trim()
        L  = $script:Ctl.tbL.Text.Trim()
        S  = $script:Ctl.tbS.Text.Trim()
        C  = $script:Ctl.tbC.Text.Trim()
        E  = $script:Ctl.tbE.Text.Trim()
    }
}

function Test-SubjectFields {
    param([hashtable]$F)
    $errs = @()
    $warns = @()
    $order = @('C', 'S', 'L', 'O', 'OU', 'CN', 'E')
    $labels = @{
        C = (Get-CertText 'csr.label.c'); S = (Get-CertText 'csr.label.s')
        L = (Get-CertText 'csr.label.l'); O = (Get-CertText 'csr.label.o')
        OU = (Get-CertText 'csr.label.ou'); CN = (Get-CertText 'csr.label.cn')
        E = (Get-CertText 'csr.label.e')
    }

    foreach ($k in $order) {
        $v = [string]$F[$k]
        if ($v -eq '') { continue }
        $lim = $script:X500Limits[$k]
        if ($v.Length -gt $lim) {
            $errs += (Get-CertText 'val.err.len' $labels[$k] $k $v.Length $lim)
        }
    }

    foreach ($k in $order) {
        $v = [string]$F[$k]
        if ($v -eq '') { continue }
        foreach ($ch in $script:DnSpecialChars.Keys) {
            if ($v.Contains($ch)) {
                $errs += (Get-CertText 'val.err.char' $labels[$k] $k $ch (Get-CertText $script:DnSpecialChars[$ch]))
            }
        }
    }

    $c = [string]$F.C
    if ($c -ne '' -and $c -notmatch '^[A-Za-z]{2}$') { $warns += (Get-CertText 'val.warn.country') }

    $e = [string]$F.E
    if ($e -ne '' -and $e -notmatch '^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$') { $warns += (Get-CertText 'val.warn.email') }

    $total = 0
    foreach ($k in $order) {
        $v = [string]$F[$k]
        if ($v -ne '') { $total += ($k.Length + 1 + $v.Length + 2) }
    }
    if ($total -gt $script:DnTotalLimit) { $errs += (Get-CertText 'val.err.total' $total $script:DnTotalLimit) }

    return [PSCustomObject]@{ Errors = $errs; Warnings = $warns; Total = $total }
}

function Update-SubjectCheck {
    $lbl = $script:Ctl.lblSubjectCheck
    if (-not $lbl) { return }
    try {
        $f = Get-SubjectFields
        $r = Test-SubjectFields $f

        $parts = @()
        foreach ($k in @('CN', 'O', 'OU', 'L', 'S', 'C', 'E')) {
            $v = [string]$f[$k]
            if ($v -ne '') { $parts += ($k + ' ' + $v.Length + '/' + $script:X500Limits[$k]) }
        }
        $lenLine = ($parts -join '  ') + '   ' + $r.Total + '/' + $script:DnTotalLimit

        if ($r.Errors.Count -gt 0) {
            $lbl.ForeColor = [System.Drawing.Color]::Firebrick
            $more = ''
            if ($r.Errors.Count -gt 1) { $more = '  ' + (Get-CertText 'val.status.more' ($r.Errors.Count - 1)) }
            $lbl.Text = (Get-CertText 'val.status.err' ($r.Errors[0] + $more))
        } elseif ($r.Warnings.Count -gt 0) {
            $lbl.ForeColor = [System.Drawing.Color]::DarkOrange
            $more = ''
            if ($r.Warnings.Count -gt 1) { $more = '  ' + (Get-CertText 'val.status.more' ($r.Warnings.Count - 1)) }
            $lbl.Text = (Get-CertText 'val.status.warn' ($r.Warnings[0] + $more))
        } else {
            $lbl.ForeColor = [System.Drawing.Color]::ForestGreen
            $lbl.Text = (Get-CertText 'val.status.ok') + '      ' + $lenLine
        }
    } catch { }
}

# ============================================================
#  日志
# ============================================================
function Write-Log {
    param([System.Windows.Forms.RichTextBox]$Box, [string]$Text, [string]$Color = 'Black')
    if (-not $Box) { return }
    $ts = (Get-Date).ToString('HH:mm:ss')
    $Box.SelectionStart = $Box.TextLength
    $Box.SelectionLength = 0
    try { $Box.SelectionColor = [System.Drawing.Color]::FromName($Color) } catch { }
    $Box.AppendText('[' + $ts + '] ' + $Text + "`r`n")
    $Box.SelectionStart = $Box.TextLength
    $Box.ScrollToCaret()
    if (-not $SelfTest) { [System.Windows.Forms.Application]::DoEvents() }
}

# ============================================================
#  小工具
# ============================================================
function New-Label {
    param([string]$Text, [int]$X, [int]$Y, [int]$W = 100, $Font = $null)
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text
    $l.Location = New-Object System.Drawing.Point($X, $Y)
    $l.Size = New-Object System.Drawing.Size($W, 22)
    $l.TextAlign = 'MiddleRight'
    if ($Font) { $l.Font = $Font }
    return $l
}

function New-Hint {
    param([string]$Text, [int]$X, [int]$Y, [int]$W = 300, $Font = $null)
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text
    $l.Location = New-Object System.Drawing.Point($X, $Y)
    $l.Size = New-Object System.Drawing.Size($W, 20)
    $l.ForeColor = [System.Drawing.Color]::Gray
    if ($Font) { $l.Font = $Font }
    return $l
}

function New-TextBox {
    param([int]$X, [int]$Y, [int]$W = 300)
    $t = New-Object System.Windows.Forms.TextBox
    $t.Location = New-Object System.Drawing.Point($X, $Y)
    $t.Size = New-Object System.Drawing.Size($W, 22)
    return $t
}

function New-Button {
    param([string]$Text, [int]$X, [int]$Y, [int]$W = 95)
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.Location = New-Object System.Drawing.Point($X, $Y)
    $b.Size = New-Object System.Drawing.Size($W, 25)
    return $b
}

function Show-Msg {
    param([string]$Text, [string]$Title, [string]$Buttons = 'OK', [string]$Icon = 'Information')
    if ($SelfTest) { return 'Yes' }
    return [System.Windows.Forms.MessageBox]::Show($Text, $Title, $Buttons, $Icon)
}

function Get-SelectedEkuOids {
    $ekus = @()
    foreach ($def in $script:EkuDefs) {
        $cb = $script:Ctl.EkuChecks[$def.Oid]
        if ($cb -and $cb.Checked) { $ekus += $def.Oid }
    }
    $custom = $script:Ctl.tbCustomOid.Text.Trim()
    if ($custom -ne '') {
        foreach ($o in ($custom -split ',')) {
            $v = $o.Trim()
            if ($v -match '^\d+(\.\d+)+$') { $ekus += $v }
        }
    }
    return $ekus
}

function Get-SelectedKeyUsages {
    $out = @()
    foreach ($name in $script:KeyUsageNames) {
        $cb = $script:Ctl.KuChecks[$name]
        if ($cb -and $cb.Checked) { $out += $name }
    }
    return $out
}

function Update-EkuAvailability {
    <# 选了 ECDSA / 后量子之后, 与密钥类型不兼容的用途灰掉并取消勾选。
       返回被取消的用途名 (供续期回填时记日志)。 #>
    $kt = (Get-SelectedKeyParams).KeyType
    $dropped = @()
    foreach ($def in $script:EkuDefs) {
        $cb = $script:Ctl.EkuChecks[$def.Oid]
        if (-not $cb) { continue }
        $ok = Test-EkuAllowedForKeyType $def.Oid $kt
        $cb.Enabled = $ok
        $cb.ForeColor = if ($ok) { [System.Drawing.SystemColors]::ControlText } else { [System.Drawing.Color]::Gray }
        if (-not $ok) {
            if ($cb.Checked) { $dropped += (Get-CertText $def.Key) }
            $cb.Checked = $false
        }
    }
    return $dropped
}

function Update-KeyUsageAvailability {
    <# 同理: EC / 后量子密钥不能加密, 对应位灰掉 #>
    $kt = (Get-SelectedKeyParams).KeyType
    $dropped = @()
    foreach ($name in $script:KeyUsageNames) {
        $cb = $script:Ctl.KuChecks[$name]
        if (-not $cb) { continue }
        $ok = Test-KeyUsageAllowedForKeyType $name $kt
        $cb.Enabled = $ok
        $cb.ForeColor = if ($ok) { [System.Drawing.SystemColors]::ControlText } else { [System.Drawing.Color]::Gray }
        if (-not $ok) {
            if ($cb.Checked) { $dropped += (Get-CertText ('keyusage.' + $name)) }
            $cb.Checked = $false
        }
    }
    return $dropped
}

function Test-PortableMode {
    $cb = $script:Ctl.cbPortable
    return ($cb -and $cb.Checked)
}

# ------------------------------------------------------------
#  字体 / INF 预览
#
#  ★ 这里曾经有个真实 bug (2.0.0 已发布版本里 "预览 INF" 一按就报
#    "值不能为 Null。参数名: family"):
#      WinForms 的事件处理器定义在 New-MainForm 内部, 却引用了该函数的
#      局部变量 ($monoName / $fontUi / $form)。函数返回后这些局部变量
#      已经没了, 处理器执行时读到 $null; PowerShell 于是绑到
#      Font(FontFamily family, float emSize) 重载, 抛出 family 为 null。
#    教训: 事件处理器只能读 $script: 作用域, 或者调用本文件的函数。
#       (Form.Font = $null 不抛异常, 所以只有第二个 Font 构造暴露了问题)
# ------------------------------------------------------------
function New-UiFont {
    <# 安全地创建字体: 家族名为空/不存在时逐级回退, 绝不把 $null 传进构造函数 #>
    param([string]$Family = '', [float]$Size = 9, [switch]$Monospace)

    $candidates = @()
    if ($Family) { $candidates += $Family }
    if ($Monospace) { $candidates += @('Consolas', 'Cascadia Mono', 'Lucida Console', 'Courier New') }
    else { $candidates += @('Microsoft YaHei UI', 'Segoe UI', 'Tahoma') }

    foreach ($c in $candidates) {
        if (-not $c) { continue }
        try { return (New-Object System.Drawing.Font($c, $Size)) } catch { }
    }
    try { return [System.Drawing.Font]::new([System.Drawing.FontFamily]::GenericMonospace, $Size) } catch { }
    try { return [System.Drawing.Font]::new([System.Drawing.FontFamily]::GenericSansSerif, $Size) } catch { }
    return [System.Windows.Forms.Control]::DefaultFont
}

function Get-SelectedKeyType {
    <# 下拉框显示的是给人看的名字 (可翻译), 这里按索引换回内部名 #>
    $names = @('rsa', 'ecdsa', 'mldsa', 'slhdsa', 'composite')
    $cb = $script:Ctl.cbKeyType
    if (-not $cb -or $cb.SelectedIndex -lt 0 -or $cb.SelectedIndex -ge $names.Count) { return 'rsa' }
    return $names[$cb.SelectedIndex]
}

function Update-KeyDetailItems {
    <# 密钥类型一变, 右边的下拉框就换成对应的东西:
       RSA -> 位数 / ECDSA -> 曲线 / 后量子 -> 算法名 #>
    $cbType = $script:Ctl.cbKeyType
    $cbDetail = $script:Ctl.cbKeyDetail
    $label = $script:Ctl.lbKeyDetail
    if (-not $cbType -or -not $cbDetail) { return }

    $kt = Get-SelectedKeyType
    $cbDetail.Items.Clear()
    switch ($kt) {
        'rsa' {
            [void]$cbDetail.Items.AddRange(@('2048', '3072', '4096'))
            if ($label) { $label.Text = (Get-CertText 'csr.label.keylen') }
        }
        'ecdsa' {
            [void]$cbDetail.Items.AddRange(@(Get-CurveNameList))
            if ($label) { $label.Text = (Get-CertText 'keytype.curve') }
        }
        default {
            foreach ($a in @(Get-PqcAlgorithmList $kt)) { [void]$cbDetail.Items.Add($a.Name) }
            if ($label) { $label.Text = (Get-CertText 'keytype.pqc') }
        }
    }
    if ($cbDetail.Items.Count -gt 0) { $cbDetail.SelectedIndex = 0 }

    # 哈希只对 RSA 有意义; 可导出/机器密钥/可移植这些 certreq 选项对非 RSA 也只是摆设
    $isRsa = ($kt -eq 'rsa')
    if ($script:Ctl.cbHash) { $script:Ctl.cbHash.Enabled = $isRsa }
    if ($script:Ctl.cbExport) { $script:Ctl.cbExport.Enabled = $isRsa }
    if ($script:Ctl.cbMachine) { $script:Ctl.cbMachine.Enabled = $isRsa }
    if ($script:Ctl.cbPortable) { $script:Ctl.cbPortable.Enabled = $isRsa }
}

function Get-SelectedKeyParams {
    <# 当前界面选出来的密钥参数, 供预览与生成共用 #>
    $kt = Get-SelectedKeyType
    $detail = ''
    if ($script:Ctl.cbKeyDetail -and $script:Ctl.cbKeyDetail.SelectedIndex -ge 0) {
        $detail = [string]$script:Ctl.cbKeyDetail.SelectedItem
    }
    $p = @{ KeyType = $kt; KeySize = 2048; Curve = 'P256'; PqcAlgorithm = ''; Label = 'RSA 2048-bit' }
    switch ($kt) {
        'rsa' {
            if ($detail -ne '') { $p.KeySize = [int]$detail }
            $p.Label = 'RSA ' + $p.KeySize + '-bit'
        }
        'ecdsa' {
            if ($detail -ne '') { $p.Curve = (ConvertTo-EcCurveName $detail) }
            $p.Label = 'ECDSA P-' + ($p.Curve -replace '^P', '')
        }
        default {
            if ($detail -eq '') { $detail = (Resolve-PqcAlgorithm $kt '').Name }
            $p.PqcAlgorithm = $detail
            $p.Label = $detail
        }
    }
    return $p
}

function Get-InfPreviewText {
    <# 生成预览内容: certreq 模式下是 INF, 可移植模式下是等价的摘要 #>
    $fields = Get-SubjectFields
    $ekus = @(Get-SelectedEkuOids)
    $kus = @(Get-SelectedKeyUsages)
    $san = @($script:SanEntries)
    $kp = Get-SelectedKeyParams

    if ($kp.KeyType -eq 'rsa' -and (-not (Test-PortableMode)) -and (Test-CertReqAvailable) -and ($kus.Count -eq 0)) {
        return (Build-InfContent -Subject $fields -EkuOids $ekus `
                  -KeyLength $kp.KeySize `
                  -HashAlg ([string]$script:Ctl.cbHash.SelectedItem) `
                  -Exportable $script:Ctl.cbExport.Checked `
                  -MachineKeySet $script:Ctl.cbMachine.Checked -SanLines $san)
    }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine((Get-CertText 'csr.group.subject') + ': ' + (Get-DistinguishedNameText $fields))
    [void]$sb.AppendLine((Get-CertText 'csr.group.eku') + ': ' + ($ekus -join ', '))
    if ($kus.Count -gt 0) {
        [void]$sb.AppendLine((Get-CertText 'csr.log.keyusage' (Format-KeyUsageText $kus)))
        [void]$sb.AppendLine((Get-CertText 'csr.log.keyusage.dotnet'))
    }
    if ($san.Count -gt 0) {
        [void]$sb.AppendLine((Get-CertText 'csr.label.sanvalue') + ': ' + ($san -join ', '))
    }
    [void]$sb.AppendLine((Get-CertText 'keytype.label') + ': ' + $kp.Label)
    [void]$sb.AppendLine((Get-CertText 'log.csr.key' $kp.KeySize ([string]$script:Ctl.cbHash.SelectedItem) $false))
    [void]$sb.AppendLine((Get-CertText 'log.csr.backend' '.NET'))
    if ($kp.KeyType -ne 'rsa') { [void]$sb.AppendLine((Get-CertText 'csr.hint.nonrsa.preview')) }
    return $sb.ToString()
}

function Show-InfPreview {
    <# 预览窗口。 -NoShow 时只构建并释放, 供自检使用 (不弹窗) #>
    param([switch]$NoShow)

    $text = Get-InfPreviewText

    $pf = New-Object System.Windows.Forms.Form
    try {
        $pf.Text = (Get-CertText 'csr.preview.title')
        $pf.Size = New-Object System.Drawing.Size(820, 520)
        $pf.StartPosition = 'CenterParent'
        $pf.Font = New-UiFont -Family $script:UiFontName -Size 9

        $rt = New-Object System.Windows.Forms.RichTextBox
        $rt.Dock = 'Fill'
        $rt.Font = New-UiFont -Monospace -Size 10
        $rt.Text = $text
        $rt.ReadOnly = $true
        $pf.Controls.Add($rt)

        if ($NoShow) { return $text }

        $owner = $script:Form
        if ($owner -and -not $owner.IsDisposed) { [void]$pf.ShowDialog($owner) }
        else { [void]$pf.ShowDialog() }
        return $text
    } finally {
        $pf.Dispose()
    }
}

# ============================================================
#  续期: 从已签发的证书 / PFX 反解申请信息, 回填「生成 CSR」表单
#  证书本身就是申请信息的存档 —— 主题 / SAN / EKU / 密钥长度 / 签名哈希
#  全在里面, 续期不需要重新手填一遍 (最容易出错的就是漏抄 SAN 和用途)
# ============================================================
function Reset-CsrForm {
    <# 清空标签页 1 的输入 (「清空」按钮与「续期回填」共用) #>
    foreach ($c in @($script:Ctl.tbCN, $script:Ctl.tbO, $script:Ctl.tbOU, $script:Ctl.tbL,
                      $script:Ctl.tbS, $script:Ctl.tbE, $script:Ctl.tbCustomOid, $script:Ctl.tbSanVal)) {
        $c.Clear()
    }
    $script:Ctl.tbC.Text = 'CN'
    $script:Ctl.lbSan.Items.Clear()
    $script:SanEntries.Clear()
    foreach ($oid in $script:Ctl.EkuChecks.Keys) {
        $script:Ctl.EkuChecks[$oid].Checked = ($oid -eq '1.3.6.1.5.5.7.3.2')
    }
    if ($script:Ctl.KuChecks) {
        foreach ($name in $script:Ctl.KuChecks.Keys) { $script:Ctl.KuChecks[$name].Checked = $false }
    }
    $script:Ctl.cbKeyType.SelectedIndex = 0
    Update-KeyDetailItems
    $null = Update-EkuAvailability
    $null = Update-KeyUsageAvailability
    $script:Ctl.cbHash.SelectedIndex = 0
    $script:Ctl.cbExport.Checked = $true
    $script:Ctl.cbMachine.Checked = $false
    $script:OutTouched = $false
    $script:Ctl.tbCN.Text = ''
}

function Read-PfxPassword {
    <# WinForms 没有内置输入框, 这里手搓一个最小的密码窗。取消返回 $null #>
    param([string]$Path = '')
    if ($SelfTest) { return '' }

    $dlg = New-Object System.Windows.Forms.Form
    try {
        $dlg.Text = (Get-CertText 'renew.pwd.title')
        $dlg.Size = New-Object System.Drawing.Size(470, 165)
        $dlg.FormBorderStyle = 'FixedDialog'
        $dlg.MaximizeBox = $false
        $dlg.MinimizeBox = $false
        $dlg.StartPosition = 'CenterParent'
        $dlg.Font = New-UiFont -Family $script:UiFontName -Size 9

        $lb = New-Label (Get-CertText 'renew.pwd.prompt') 12 22 430
        $lb.TextAlign = 'MiddleLeft'
        $dlg.Controls.Add($lb)

        $tb = New-TextBox 14 50 424
        $tb.UseSystemPasswordChar = $true
        if ($script:Ctl.tbPwd2) { $tb.Text = $script:Ctl.tbPwd2.Text }
        $dlg.Controls.Add($tb)

        $ok = New-Button 'OK' 258 92 85
        $ok.DialogResult = 'OK'
        $dlg.Controls.Add($ok)

        $cancel = New-Button 'Cancel' 353 92 85
        $cancel.DialogResult = 'Cancel'
        $dlg.Controls.Add($cancel)

        $dlg.AcceptButton = $ok
        $dlg.CancelButton = $cancel

        $owner = $script:Form
        if ($owner -and -not $owner.IsDisposed) { $r = $dlg.ShowDialog($owner) }
        else { $r = $dlg.ShowDialog() }
        if ($r -ne 'OK') { return $null }
        return $tb.Text
    } finally {
        $dlg.Dispose()
    }
}

function Import-CertToCsrForm {
    <# 反解证书并回填标签页 1; 返回 Get-CertificateProfile 的结果 #>
    param([string]$Path, [string]$Password = '')

    $cert = $null
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    if ($ext -eq '.pfx' -or $ext -eq '.p12') {
        $pfx = ConvertFrom-PfxFile -Path $Path -Password $Password
        $cert = $pfx.Leaf
        if (-not $cert -and $pfx.All.Count -gt 0) { $cert = $pfx.All[0] }
    } else {
        $cert = Get-CertificateFromFile $Path
    }
    if (-not $cert) { throw (Get-CertText 'err.cert.unreadable' $Path) }

    $prof = Get-CertificateProfile $cert

    # 先清空再回填, 避免上一张证书的字段残留
    Reset-CsrForm
    $f = $prof.Fields
    $script:Ctl.tbO.Text  = [string]$f.O
    $script:Ctl.tbOU.Text = [string]$f.OU
    $script:Ctl.tbL.Text  = [string]$f.L
    $script:Ctl.tbS.Text  = [string]$f.S
    $script:Ctl.tbE.Text  = [string]$f.E
    if ([string]$f.C -ne '') { $script:Ctl.tbC.Text = [string]$f.C }

    # SAN: 条目格式与 New-SanExtensionDer 一致, 可直接复用
    foreach ($entry in @($prof.San)) {
        [void]$script:SanEntries.Add($entry)
        [void]$script:Ctl.lbSan.Items.Add($entry)
    }

    # EKU: 预置项打勾, 其余 (私有 OID) 写进自定义框
    $custom = @()
    foreach ($oid in @($prof.Eku)) {
        if ($script:Ctl.EkuChecks.ContainsKey($oid)) { $script:Ctl.EkuChecks[$oid].Checked = $true }
        else { $custom += $oid }
    }
    if ($custom.Count -gt 0) { $script:Ctl.tbCustomOid.Text = ($custom -join ',') }

    # 密钥用法: 证书里有哪几位就勾哪几位 (没有该扩展时保持全空)
    if ($script:Ctl.KuChecks) {
        foreach ($name in $script:Ctl.KuChecks.Keys) {
            $script:Ctl.KuChecks[$name].Checked = (@($prof.KeyUsage) -contains $name)
        }
    }

    # 密钥类型: 沿用旧证书的算法 (ECDSA 换回同曲线, 后量子换回同算法)
    $ktNames = @('rsa', 'ecdsa', 'mldsa', 'slhdsa', 'composite')
    $ktIdx = [Array]::IndexOf($ktNames, [string]$prof.KeyType)
    if ($ktIdx -lt 0) { $ktIdx = 0 }
    $script:Ctl.cbKeyType.SelectedIndex = $ktIdx
    Update-KeyDetailItems
    $droppedUse = @()
    $droppedUse += (Update-EkuAvailability)
    $droppedUse += (Update-KeyUsageAvailability)
    if ($droppedUse.Count -gt 0) {
        Write-Log -Box $script:Ctl.log1 -Text (Get-CertText 'renew.log.dropped' ($droppedUse -join ', ') $prof.Label) -Color 'DarkGoldenrod'
    }

    $kt = $ktNames[$ktIdx]
    $detail = ''
    switch ($kt) {
        'rsa'   { $detail = [string](Get-NearestKeySize $prof.KeySize) }
        'ecdsa' { if ($prof.Curve) { $detail = $prof.Curve } }
        default { if ($prof.PqcAlgorithm) { $detail = $prof.PqcAlgorithm } }
    }
    $dIdx = [Array]::IndexOf(@($script:Ctl.cbKeyDetail.Items | ForEach-Object { [string]$_ }), [string]$detail)
    if ($dIdx -ge 0) { $script:Ctl.cbKeyDetail.SelectedIndex = $dIdx }

    $hash = $prof.Hash
    if ($hash -eq 'SHA1' -or $hash -eq '') { $hash = 'SHA256' }
    $hIdx = [Array]::IndexOf(@('SHA256', 'SHA384', 'SHA512'), [string]$hash)
    if ($hIdx -ge 0) { $script:Ctl.cbHash.SelectedIndex = $hIdx }

    # CN 最后写: 会触发「输出文件名跟随 CN」的逻辑
    $script:OutTouched = $false
    $script:Ctl.tbCN.Text = [string]$f.CN

    return $prof
}

function Invoke-RenewFill {
    <# 「从证书回填」按钮的完整流程: 选文件 -> 解密码 -> 回填 -> 报告 #>
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = (Get-CertText 'renew.dlg.title')
    $ofd.Filter = (Get-CertText 'renew.filter')
    $seed = [string]$script:Ctl.tbCert2.Text
    if ($seed) {
        $d0 = [System.IO.Path]::GetDirectoryName($seed)
        if ($d0 -and (Test-Path -LiteralPath $d0)) { $ofd.InitialDirectory = $d0 }
    }
    # 自检时不能弹文件框 (调用方会直接用 Import-CertToCsrForm)
    if (-not $SelfTest) {
        if ($ofd.ShowDialog() -ne 'OK') { return $null }
    }
    $path = $ofd.FileName
    if ($path -eq '') { return $null }

    $pwd = ''
    $ext = [System.IO.Path]::GetExtension($path).ToLowerInvariant()
    if ($ext -eq '.pfx' -or $ext -eq '.p12') {
        $pwd = Read-PfxPassword -Path $path
        if ($null -eq $pwd) { return $null }
    }

    $prof = $null
    try {
        $prof = Import-CertToCsrForm -Path $path -Password $pwd
    } catch {
        Write-Log $script:Ctl.log1 ((Get-CertText 'renew.log.failed') + ': ' + $_.Exception.Message) 'Red'
        [void](Show-Msg $_.Exception.Message (Get-CertText 'renew.log.failed') 'OK' 'Error')
        return $null
    }

    Write-Log $script:Ctl.log1 (Get-CertText 'renew.log.header') 'Navy'
    Write-Log $script:Ctl.log1 (Get-CertText 'renew.log.source' $path) 'Gray'
    foreach ($line in ((Get-CertificateProfileText $prof) -split "`n")) {
        Write-Log $script:Ctl.log1 ('  ' + $line) 'DarkGreen'
    }
    if ($prof.Hash -eq 'SHA1') {
        Write-Log $script:Ctl.log1 ('  ' + (Get-CertText 'renew.warn.sha1')) 'DarkYellow'
    }
    if ((Get-NearestKeySize $prof.KeySize) -ne $prof.KeySize) {
        Write-Log $script:Ctl.log1 ('  ' + (Get-CertText 'renew.warn.keysize' $prof.KeySize (Get-NearestKeySize $prof.KeySize))) 'DarkYellow'
    }
    if (@($prof.Eku).Count -eq 0) {
        Write-Log $script:Ctl.log1 ('  ' + (Get-CertText 'renew.warn.noeku')) 'DarkYellow'
    }
    if (@($prof.ExtraDn).Count -gt 0) {
        Write-Log $script:Ctl.log1 ('  ' + (Get-CertText 'renew.warn.extra.dn' (@($prof.ExtraDn) -join ', '))) 'DarkYellow'
    }
    $customOids = @()
    foreach ($oid in @($prof.Eku)) {
        if (-not $script:Ctl.EkuChecks.ContainsKey($oid)) { $customOids += $oid }
    }
    if ($customOids.Count -gt 0) {
        Write-Log $script:Ctl.log1 ('  ' + (Get-CertText 'renew.log.custom' ($customOids -join ', '))) 'DarkYellow'
    }
    Write-Log $script:Ctl.log1 ('  ' + (Get-CertText 'renew.log.next')) 'Navy'

    $body = Get-CertText 'renew.ok.body' $prof.SubjectText @($prof.San).Count @($prof.Eku).Count `
                (Get-NearestKeySize $prof.KeySize) $(if ($prof.Hash -eq 'SHA1' -or $prof.Hash -eq '') { 'SHA256' } else { $prof.Hash })
    [void](Show-Msg $body (Get-CertText 'renew.ok.title') 'OK' 'Information')
    return $prof
}

# ============================================================
#  批量续期 (菜单: 工具 -> 批量续期)
# ============================================================
function Invoke-BatchRenewDialog {
    <# 选源文件夹 -> 选输出文件夹 -> 逐个反解并生成 -> 汇总 + CSV 报告。
       -Path / -OutDirectory 直接给路径时跳过选择框; -NoShow 不弹任何对话框 (自检用)。
       单个证书失败只记一行红字, 不影响其它证书。 #>
    param(
        [string]$Path = '',
        [string]$OutDirectory = '',
        [string]$Password = '',
        [switch]$NoShow
    )

    if ($Path -eq '') {
        if ($SelfTest) { return }
        $srcDlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $srcDlg.Description = (Get-CertText 'renew.batch.src.title')
        $srcDlg.ShowNewFolderButton = $false
        $srcResult = $srcDlg.ShowDialog()
        if ($srcResult -ne 'OK') { $srcDlg.Dispose(); return }
        $Path = $srcDlg.SelectedPath
        $srcDlg.Dispose()
    }

    if ($Path -eq '' -or -not (Test-Path -LiteralPath $Path)) {
        [void](Show-Msg (Get-CertText 'err.file.notfound' $Path) (Get-CertText 'renew.batch.title') 'OK' 'Warning')
        return
    }

    $files = @(Get-CertificateSourceFiles -Path $Path)
    if ($files.Count -eq 0) {
        [void](Show-Msg (Get-CertText 'renew.batch.none') (Get-CertText 'renew.batch.title') 'OK' 'Information')
        return
    }

    # 目录里有 PFX 就必须先要密码 —— 不给密码的话每个 PFX 都会以"读不出来"失败
    if ($Password -eq '') {
        $pfxFiles = @($files | Where-Object { @('.pfx', '.p12') -contains $_.Extension.ToLowerInvariant() })
        if ($pfxFiles.Count -gt 0) {
            $entered = Read-PfxPassword -Path $pfxFiles[0].FullName
            if ($null -eq $entered) { return }   # 取消 -> 整批不跑
            $Password = $entered
        }
    }

    if ($OutDirectory -eq '') {
        if ($SelfTest) { return }
        $outDlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $outDlg.Description = (Get-CertText 'renew.batch.out.title')
        $outDlg.ShowNewFolderButton = $true
        $outDlg.SelectedPath = $Path
        $outResult = $outDlg.ShowDialog()
        if ($outResult -ne 'OK') { $outDlg.Dispose(); return }
        $OutDirectory = $outDlg.SelectedPath
        $outDlg.Dispose()
    }

    if (-not $SelfTest) {
        $confirm = Show-Msg (Get-CertText 'renew.batch.confirm' $Path $files.Count $OutDirectory) `
                    (Get-CertText 'renew.batch.title') 'YesNo' 'Question'
        if ($confirm -ne 'Yes') { return }
    }

    $log = $script:Ctl.log1
    Write-Log -Box $log -Text (Get-CertText 'renew.log.header') -Color 'DarkCyan'
    Write-Log -Box $log -Text (Get-CertText 'cli.renewbatch.target' $Path) -Color 'Black'

    $onProgress = {
        param($item, $index, $total)
        $statusText = Get-CertText ('renew.batch.status.' + $item.Status)
        $fileLabel = [System.IO.Path]::GetFileName($item.Source)
        if ($item.Status -eq 'failed') {
            Write-Log -Box $script:Ctl.log1 -Text ($statusText + '  ' + $fileLabel + ': ' + $item.Message) -Color 'Red'
            return
        }
        $label = $item.CN
        if ($label -eq '') { $label = $fileLabel }
        $color = 'DarkGoldenrod'
        if ($item.Status -eq 'renewed') { $color = 'DarkGreen' }
        $line = Get-CertText 'renew.batch.progress' $index $total ($statusText + '  ' + $label)
        Write-Log -Box $script:Ctl.log1 -Text $line -Color $color
    }

    $results = @(Invoke-BatchRenew -Path $Path -OutDirectory $OutDirectory -Password $Password `
                    -OnProgress $onProgress)

    $summary = Get-BatchRenewSummaryText $results
    Write-Log -Box $log -Text $summary -Color 'DarkCyan'

    $reportPath = Join-Path ([System.IO.Path]::GetFullPath($OutDirectory)) 'renew-report.csv'
    try {
        Write-BatchRenewReport -Results $results -Path $reportPath
        Write-Log -Box $log -Text (Get-CertText 'cli.renewbatch.report' $reportPath) -Color 'Black'
    } catch {
        Write-Log -Box $log -Text $_.Exception.Message -Color 'Red'
        $reportPath = ''
    }

    if (-not $NoShow) {
        $renewed = @($results | Where-Object { $_.Status -eq 'renewed' }).Count
        $skipped = @($results | Where-Object { $_.Status -eq 'exists' }).Count
        $dup = @($results | Where-Object { $_.Status -eq 'duplicate' }).Count
        $failed = @($results | Where-Object { $_.Status -eq 'failed' }).Count
        $body = Get-CertText 'renew.batch.ok.body' $renewed $skipped $dup $failed $reportPath
        [void](Show-Msg $body (Get-CertText 'renew.batch.ok.title') 'OK' 'Information')
    }

    return $results
}

# ============================================================
#  生成 CSR
# ============================================================
function Invoke-GenerateCsr {
    $vr = Test-SubjectFields (Get-SubjectFields)

    if ($vr.Errors.Count -gt 0) {
        $msg = (Get-CertText 'msg.invalid.header') + "`r`n`r`n"
        $i = 1
        foreach ($e in $vr.Errors) { $msg += '  ' + $i + ') ' + $e + "`r`n"; $i++ }
        $msg += "`r`n" + (Get-CertText 'msg.invalid.limits') + "`r`n" + (Get-CertText 'msg.invalid.chars')
        [void](Show-Msg $msg (Get-CertText 'msg.title.invalid') 'OK' 'Error')
        Write-Log $script:Ctl.log1 (Get-CertText 'msg.invalid.header') 'Red'
        return
    }

    if ($vr.Warnings.Count -gt 0) {
        $msg = (Get-CertText 'msg.warn.header') + "`r`n`r`n"
        $i = 1
        foreach ($w in $vr.Warnings) { $msg += '  ' + $i + ') ' + $w + "`r`n"; $i++ }
        $msg += "`r`n" + (Get-CertText 'msg.warn.footer')
        if ((Show-Msg $msg (Get-CertText 'msg.title.remind') 'YesNo' 'Warning') -ne 'Yes') { return }
    }

    if ($script:Ctl.tbCN.Text.Trim() -eq '') {
        [void](Show-Msg (Get-CertText 'msg.cn.required') (Get-CertText 'msg.title.missing') 'OK' 'Warning')
        return
    }

    $ekus = @(Get-SelectedEkuOids)
    if ($ekus.Count -eq 0) {
        if ((Show-Msg (Get-CertText 'msg.eku.none') (Get-CertText 'ui.warning') 'YesNo' 'Warning') -ne 'Yes') { return }
    }
    $kus = @(Get-SelectedKeyUsages)

    $outFile = $script:Ctl.tbOut.Text.Trim()
    if ($outFile -eq '') {
        [void](Show-Msg (Get-CertText 'msg.out.required') (Get-CertText 'ui.info') 'OK' 'Warning')
        return
    }

    $portable = Test-PortableMode
    $kp = Get-SelectedKeyParams
    # certreq 的 INF 既写不了 2.5.29.15 (密钥用法), 也写不了非 RSA 密钥, 两种都走 .NET (私钥落成 .key)
    $kuForcesDotnet = ($kus.Count -gt 0) -and (-not $portable) -and (Test-CertReqAvailable)
    $keyTypeForcesDotnet = ($kp.KeyType -ne 'rsa') -and (Test-CertReqAvailable)
    $useCertReq = (-not $portable) -and (Test-CertReqAvailable) -and ($kus.Count -eq 0) -and ($kp.KeyType -eq 'rsa')

    # ---- 覆盖确认 ----
    if (Test-Path -LiteralPath $outFile) {
        $cur = Get-Item -LiteralPath $outFile
        $msg = Get-CertText 'msg.exists.body' $outFile $cur.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
        $r = Show-Msg $msg (Get-CertText 'msg.title.exists') 'YesNo' 'Warning'
        if ($r -ne 'Yes') {
            $dir = [System.IO.Path]::GetDirectoryName($outFile)
            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($outFile)
            $ext = [System.IO.Path]::GetExtension($outFile)
            for ($i = 2; $i -le 99; $i++) {
                $cand = Join-Path $dir ($baseName + '-' + $i + $ext)
                if (-not (Test-Path -LiteralPath $cand)) {
                    $script:OutTouched = $true
                    $script:Ctl.tbOut.Text = $cand
                    $outFile = $cand
                    Write-Log $script:Ctl.log1 (Get-CertText 'msg.renamed' (Split-Path $outFile -Leaf)) 'DarkGreen'
                    break
                }
            }
        }
    }

    $fields = Get-SubjectFields
    $keySize = $kp.KeySize
    $hash = [string]$script:Ctl.cbHash.SelectedItem
    $san = @($script:SanEntries)
    $outDir = [System.IO.Path]::GetDirectoryName($outFile)
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
        [void][System.IO.Directory]::CreateDirectory($outDir)
    }

    Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.header') 'Navy'
    Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.output' (Split-Path $outFile -Leaf))
    Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.eku' ($ekus -join ', '))
    if ($kus.Count -gt 0) { Write-Log $script:Ctl.log1 (Get-CertText 'csr.log.keyusage' (Format-KeyUsageText $kus)) }
    if ($kp.KeyType -eq 'rsa') { Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.key' $keySize $hash $script:Ctl.cbMachine.Checked) }
    else { Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.keytype' $kp.Label) }
    if ($san.Count -gt 0) { Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.san' ($san -join ', ')) }
    Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.backend' $(if ($useCertReq) { 'certreq' } else { '.NET' }))

    try {
        if ($useCertReq) {
            # ---------- certreq: 私钥留在本机密钥容器 ----------
            $inf = Build-InfContent -Subject $fields -EkuOids $ekus -KeyLength $keySize `
                     -HashAlg $hash -Exportable $script:Ctl.cbExport.Checked `
                     -MachineKeySet $script:Ctl.cbMachine.Checked -SanLines $san

            $before = @()
            foreach ($loc in (Get-RequestStoreLocations)) {
                $before += @(Get-ChildItem -Path $loc -ErrorAction SilentlyContinue | ForEach-Object { $_.Thumbprint })
            }

            $r = New-CsrViaCertReq -OutFile $outFile -InfContent $inf -KeepInf:$script:Ctl.cbSaveInf.Checked
            foreach ($line in ($r.Output -split "`r?`n")) {
                if ($line.Trim() -ne '') { Write-Log $script:Ctl.log1 ('  ' + $line.Trim()) 'DarkGreen' }
            }
            if (-not $r.Ok) {
                Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.failed') 'Red'
                [void](Show-Msg (Get-CertText 'log.csr.failed') (Get-CertText 'ui.failed') 'OK' 'Error')
                return
            }

            $size = (Get-Item -LiteralPath $outFile).Length
            Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.done' $outFile $size) 'DarkGreen'
            Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.keynotfile') 'Gray'

            # 记录这次的私钥容器
            try {
                $after = @()
                foreach ($loc in (Get-RequestStoreLocations)) {
                    $after += @(Get-ChildItem -Path $loc -ErrorAction SilentlyContinue)
                }
                $newReq = $after | Where-Object { $before -notcontains $_.Thumbprint } | Select-Object -First 1
                if ($newReq) {
                    $oc = Find-OrphanKeyContainer -Cert $newReq -IncludeMachine
                    if ($oc) {
                        Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.container' $oc.Container $oc.KeyNumber $oc.Machine) 'DarkGreen'
                        Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.containerhint') 'Gray'
                    } else {
                        Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.containernone') 'DarkOrange'
                    }
                }
            } catch {
                Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.containerskip' $_.Exception.Message) 'DarkOrange'
            }
        } else {
            # ---------- .NET: 私钥写成文件 ----------
            if ($kuForcesDotnet) {
                Write-Log $script:Ctl.log1 (Get-CertText 'csr.log.keyusage.dotnet') 'DarkOrange'
            }
            if ($keyTypeForcesDotnet) {
                Write-Log $script:Ctl.log1 (Get-CertText 'cli.csr.keytype.dotnet' $kp.Label) 'DarkOrange'
            }
            $keyInfo = New-CsrKey -KeyType $kp.KeyType -KeySize $kp.KeySize -Curve $kp.Curve -PqcAlgorithm $kp.PqcAlgorithm
            try {
                $req = New-CsrRequest -Fields $fields -EkuOids $ekus -SanEntries $san -KeyUsage $kus `
                          -HashAlgorithm $hash -KeyInfo $keyInfo

                Write-TextFileNoBom $outFile $req.Pem
                $size = (Get-Item -LiteralPath $outFile).Length
                Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.done' $outFile $size) 'DarkGreen'

                $keyFile = [System.IO.Path]::ChangeExtension($outFile, '.key')
                $fmt = $(if ($kp.KeyType -eq 'rsa') { 'Pkcs1' } else { 'Pkcs8' })
                Write-TextFileNoBom $keyFile (Export-CsrKeyText $keyInfo $fmt)
                Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.keyfile' $keyFile) 'DarkGreen'
                Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.keyfilewarn') 'DarkOrange'
                Write-Log $script:Ctl.log1 (Get-CertText 'log.portable.notice') 'Gray'
            } finally {
                try { $keyInfo.Key.Dispose() } catch { }
            }
        }

        Write-Log $script:Ctl.log1 ''
        Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.nextstep1' $outFile) 'Gray'
        Write-Log $script:Ctl.log1 (Get-CertText 'log.csr.nextstep2') 'Gray'

        $body = Get-CertText 'msg.csr.ok.body' $outFile $size
        if ((Show-Msg $body (Get-CertText 'ui.success') 'YesNo' 'Information') -eq 'Yes') {
            if ($outDir -and -not $SelfTest) { Start-Process -FilePath $outDir -ErrorAction SilentlyContinue }
        }
    } catch {
        Write-Log $script:Ctl.log1 (Get-CertText 'err.generic' $_.Exception.Message) 'Red'
        [void](Show-Msg $_.Exception.Message (Get-CertText 'ui.error') 'OK' 'Error')
    }
}

# ============================================================
#  标签页 2 的各种动作
# ============================================================
function Get-SelectedMode {
    for ($i = 0; $i -lt $script:ModeRadios.Count; $i++) {
        if ($script:ModeRadios[$i].Checked) { return $i }
    }
    return 0
}

function Resolve-LocalPrivateKey {
    <# 返回 @{ Params; Source } 或 $null #>
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string]$KeyPath)

    if ($KeyPath -ne '') {
        $p = Read-PrivateKeyFile $KeyPath
        return [PSCustomObject]@{ Params = $p; Source = (Get-CertText 'cli.key.from.file' $KeyPath) }
    }

    if (-not (Test-IsWindowsHost)) { return $null }

    $found = Find-CertWithPrivateKey $Cert
    if ($found) {
        $rsa = Get-RsaFromCert $found
        if ($rsa) {
            try { $p = $rsa.ExportParameters($true) } catch { $p = $null } finally { try { $rsa.Dispose() } catch { } }
            if ($p -and $p.Modulus) {
                return [PSCustomObject]@{ Params = $p; Source = (Get-CertText 'cli.key.from.store' $found.Thumbprint) }
            }
        }
    }

    Write-Log $script:Ctl.log2 (Get-CertText 'log.scan.containers') 'Navy'
    $oc = Find-OrphanKeyContainer -Cert $Cert -IncludeMachine
    if ($oc) {
        Write-Log $script:Ctl.log2 (Get-CertText 'log.orphan.found' $oc.Container) 'DarkGreen'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.orphan.meta' $oc.KeyNumber $oc.Machine) 'Gray'
        $p = Get-RsaParamsFromContainer -Container $oc.Container -KeyNumber $oc.KeyNumber -Machine:$oc.Machine -Private
        return [PSCustomObject]@{ Params = $p; Source = (Get-CertText 'cli.key.from.container' $oc.Container) }
    }
    return $null
}

function Invoke-CertInfo {
    $script:Ctl.log2.Clear()
    $cf = $script:Ctl.tbCert2.Text.Trim()
    if ($cf -eq '') {
        [void](Show-Msg (Get-CertText 'msg.cert.required') (Get-CertText 'ui.info') 'OK' 'Warning')
        return
    }
    try {
        $ext = [System.IO.Path]::GetExtension($cf).ToLowerInvariant()
        if ($ext -eq '.pfx' -or $ext -eq '.p12') {
            $pfx = ConvertFrom-PfxFile -Path $cf -Password $script:Ctl.tbPwd2.Text
            $first = $true
            foreach ($c in $pfx.All) {
                if (-not $first) { Write-Log $script:Ctl.log2 ('-' * 60) 'DarkGray' }
                foreach ($line in ((Get-CertSummary $c) -split "`n")) { Write-Log $script:Ctl.log2 $line }
                $first = $false
            }
        } else {
            $cert = Get-CertificateFromFile $cf
            foreach ($line in ((Get-CertSummary $cert) -split "`n")) { Write-Log $script:Ctl.log2 $line }
        }
    } catch {
        Write-Log $script:Ctl.log2 (Get-CertText 'log.read.fail' $_.Exception.Message) 'Red'
    }
}

function Invoke-VerifyMatch {
    $script:Ctl.log2.Clear()
    $cf = $script:Ctl.tbCert2.Text.Trim()
    if ($cf -eq '') {
        [void](Show-Msg (Get-CertText 'msg.cert.required') (Get-CertText 'ui.info') 'OK' 'Warning')
        return
    }
    try {
        $cert = Get-CertificateFromFile $cf
        Write-Log $script:Ctl.log2 (Get-CertText 'log.cert' (($cert.Subject -split ',')[0]))
        $resolved = Resolve-LocalPrivateKey -Cert $cert -KeyPath $script:Ctl.tbKey2.Text.Trim()
        if (-not $resolved) {
            Write-Log $script:Ctl.log2 (Get-CertText 'log.no.key') 'Red'
            Write-Log $script:Ctl.log2 (Get-CertText 'log.no.key.hint') 'DarkOrange'
            return
        }
        Write-Log $script:Ctl.log2 $resolved.Source 'Gray'
        if (Test-KeyMatchesCert -Cert $cert -Params $resolved.Params) {
            Write-Log $script:Ctl.log2 (Get-CertText 'log.match.ok') 'DarkGreen'
        } else {
            Write-Log $script:Ctl.log2 (Get-CertText 'log.match.bad') 'Red'
        }
    } catch {
        Write-Log $script:Ctl.log2 (Get-CertText 'log.verify.fail' $_.Exception.Message) 'Red'
    }
}

function Invoke-ExportKey {
    $script:Ctl.log2.Clear()
    $cf = $script:Ctl.tbCert2.Text.Trim()
    if ($cf -eq '') {
        [void](Show-Msg (Get-CertText 'msg.cert.required') (Get-CertText 'ui.info') 'OK' 'Warning')
        return
    }
    try {
        $cert = Get-CertificateFromFile $cf
        Write-Log $script:Ctl.log2 (Get-CertText 'log.cert' (($cert.Subject -split ',')[0]))
        Write-Log $script:Ctl.log2 (Get-CertText 'log.thumb' $cert.Thumbprint)

        $resolved = Resolve-LocalPrivateKey -Cert $cert -KeyPath $script:Ctl.tbKey2.Text.Trim()
        if (-not $resolved) {
            Write-Log $script:Ctl.log2 (Get-CertText 'log.no.key') 'Red'
            Write-Log $script:Ctl.log2 (Get-CertText 'log.no.key.hint') 'DarkOrange'
            return
        }
        if (-not (Test-KeyMatchesCert -Cert $cert -Params $resolved.Params)) {
            Write-Log $script:Ctl.log2 (Get-CertText 'log.match.bad') 'Red'
            return
        }

        $dir = [System.IO.Path]::GetDirectoryName($cf)
        $name = [System.IO.Path]::GetFileNameWithoutExtension($cf) + '-key.pem'
        if ($dir) { $keyPath = [System.IO.Path]::Combine($dir, $name) } else { $keyPath = $name }
        Write-TextFileNoBom $keyPath (ConvertTo-PemPrivateKey $resolved.Params 'Pkcs1')

        Write-Log $script:Ctl.log2 (Get-CertText 'log.exported' $keyPath) 'DarkGreen'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.export.src' $resolved.Source) 'Gray'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.export.fmt' 'PKCS#1') 'Gray'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.export.warn') 'DarkOrange'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.export.next') 'Gray'
    } catch {
        Write-Log $script:Ctl.log2 (Get-CertText 'log.export.fail' $_.Exception.Message) 'Red'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.export.failhint') 'DarkOrange'
    }
}

function Invoke-MergeRun {
    $script:Ctl.log2.Clear()
    $mode = Get-SelectedMode
    $cf = $script:Ctl.tbCert2.Text.Trim()
    $kf = $script:Ctl.tbKey2.Text.Trim()
    $out = $script:Ctl.tbOut2.Text.Trim()
    $pwd = $script:Ctl.tbPwd2.Text

    Write-Log $script:Ctl.log2 (Get-CertText 'log.mode.header' $script:ModeRadios[$mode].Text) 'Navy'

    try {
        # ---------- 模式 0 / 1: 合并 PFX ----------
        if ($mode -eq 0 -or $mode -eq 1) {
            if ($cf -eq '') { throw (Get-CertText 'msg.cert.required') }
            if ($out -eq '') { throw (Get-CertText 'msg.outpath.required') }
            if ($pwd -eq '') { throw (Get-CertText 'msg.pwd.required') }

            $cert = Get-CertificateFromFile $cf
            Write-Log $script:Ctl.log2 (Get-CertText 'log.cert' (($cert.Subject -split ',')[0]))

            $resolved = $null
            if ($mode -eq 1) {
                if ($kf -eq '') { throw (Get-CertText 'msg.key.required') }
                $resolved = Resolve-LocalPrivateKey -Cert $cert -KeyPath $kf
            } else {
                $found = $null
                if (Test-IsWindowsHost) { $found = Find-CertWithPrivateKey $cert }
                if (-not $found -and $script:Ctl.cbInstall.Checked) {
                    Write-Log $script:Ctl.log2 (Get-CertText 'log.install.requested') 'Navy'
                    $acc = Install-CertificateFromFile -CertPath $cf
                    foreach ($line in ($acc.Message -split "`r?`n")) {
                        if ($line.Trim() -ne '') {
                            $color = 'DarkRed'
                            if ($acc.Ok) { $color = 'DarkGreen' }
                            Write-Log $script:Ctl.log2 ('  ' + $line.Trim()) $color
                        }
                    }
                    if (Test-IsWindowsHost) { $found = Find-CertWithPrivateKey $cert }
                    if ($found) { Write-Log $script:Ctl.log2 (Get-CertText 'log.install.paired') 'DarkGreen' }
                } elseif (-not $found) {
                    Write-Log $script:Ctl.log2 (Get-CertText 'log.install.skipped') 'Gray'
                }

                if ($found) {
                    $rsa = Get-RsaFromCert $found
                    try { $p = $rsa.ExportParameters($true) } finally { try { $rsa.Dispose() } catch { } }
                    $resolved = [PSCustomObject]@{ Params = $p; Source = (Get-CertText 'cli.key.from.store' $found.Thumbprint) }
                } else {
                    $resolved = Resolve-LocalPrivateKey -Cert $cert -KeyPath ''
                }
            }

            if (-not $resolved) {
                throw ("`r`n" + (Get-CertText 'log.no.key') + "`r`n`r`n" + (Get-CertText 'log.no.key.hint') +
                       "`r`n`r`n" + (Get-CertText 'log.export.next'))
            }
            Write-Log $script:Ctl.log2 $resolved.Source 'Gray'

            if (-not (Test-KeyMatchesCert -Cert $cert -Params $resolved.Params)) {
                throw (Get-CertText 'log.match.bad')
            }
            Write-Log $script:Ctl.log2 (Get-CertText 'log.verify.pass') 'DarkGreen'

            $chain = @()
            if ($script:Ctl.cbChain.Checked) {
                foreach ($c in (Get-AllCertificatesFromFile $cf)) {
                    if ($c.Thumbprint -ne $cert.Thumbprint) { $chain += $c }
                }
                if ($chain.Count -gt 0) { Write-Log $script:Ctl.log2 (Get-CertText 'log.chain.count' $chain.Count) }
            }

            $outDir = [System.IO.Path]::GetDirectoryName($out)
            if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
                [void][System.IO.Directory]::CreateDirectory($outDir)
            }

            $size = New-PfxFromCertAndKey -Cert $cert -Params $resolved.Params -PfxPath $out `
                        -Password $pwd -Chain $chain
            Write-Log $script:Ctl.log2 (Get-CertText 'log.out.size' $out $size) 'DarkGreen'

            $back = ConvertFrom-PfxFile -Path $out -Password $pwd
            Write-Log $script:Ctl.log2 (Get-CertText 'log.readback' ([bool]$back.Leaf))
            if ($back.Leaf -and $back.Params) {
                Write-Log $script:Ctl.log2 (Get-CertText 'log.pfx.good') 'DarkGreen'
            } else {
                Write-Log $script:Ctl.log2 (Get-CertText 'log.pfx.bad') 'Red'
            }
            [void](Show-Msg (Get-CertText 'msg.pfx.ok.body' $out $size ([bool]$back.Leaf)) `
                        (Get-CertText 'ui.success') 'OK' 'Information')
            return
        }

        # ---------- 模式 2: 合并 PEM ----------
        if ($mode -eq 2) {
            if ($cf -eq '') { throw (Get-CertText 'msg.cert.required') }
            if ($kf -eq '') { throw (Get-CertText 'msg.key.required') }
            if ($out -eq '') { throw (Get-CertText 'msg.outpath.required') }

            $cert = Get-CertificateFromFile $cf
            $parms = Read-PrivateKeyFile $kf
            if (-not (Test-KeyMatchesCert -Cert $cert -Params $parms)) { throw (Get-CertText 'log.match.bad') }
            Write-Log $script:Ctl.log2 (Get-CertText 'log.verify.pass') 'DarkGreen'

            $chain = @()
            if ($script:Ctl.cbChain.Checked) {
                foreach ($c in (Get-AllCertificatesFromFile $cf)) {
                    if ($c.Thumbprint -ne $cert.Thumbprint) { $chain += $c }
                }
            }

            $text = New-MergedPemText -Cert $cert -Params $parms -Chain $chain -KeyFormat 'Pkcs1'
            $outDir = [System.IO.Path]::GetDirectoryName($out)
            if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
                [void][System.IO.Directory]::CreateDirectory($outDir)
            }
            Write-TextFileNoBom $out $text
            Write-Log $script:Ctl.log2 (Get-CertText 'log.out.size' $out (Get-Item -LiteralPath $out).Length) 'DarkGreen'
            Write-Log $script:Ctl.log2 (Get-CertText 'log.pem.note') 'Gray'
            [void](Show-Msg (Get-CertText 'msg.pem.ok.body' $out) (Get-CertText 'ui.success') 'OK' 'Information')
            return
        }

        # ---------- 模式 3: 拆解 PFX ----------
        if ($mode -eq 3) {
            if ($cf -eq '') { throw (Get-CertText 'msg.cert.required') }
            if ($pwd -eq '') { throw (Get-CertText 'msg.pfx.pwd.required') }

            $pfx = ConvertFrom-PfxFile -Path $cf -Password $pwd
            Write-Log $script:Ctl.log2 (Get-CertText 'log.split.count' $pfx.Count)
            foreach ($c in $pfx.All) {
                Write-Log $script:Ctl.log2 (Get-CertText 'log.split.item' (($c.Subject -split ',')[0]) $c.HasPrivateKey)
            }
            if (-not $pfx.Leaf) { throw (Get-CertText 'log.split.noLeaf') }
            if (-not $pfx.Params) { throw (Get-CertText 'err.key.not.exportable') }

            if ($out -ne '') {
                $baseDir = [System.IO.Path]::GetDirectoryName($out)
                $baseName = [System.IO.Path]::GetFileNameWithoutExtension($out)
            } else {
                $baseDir = [System.IO.Path]::GetDirectoryName($cf)
                $baseName = [System.IO.Path]::GetFileNameWithoutExtension($cf)
            }
            if (-not $baseDir) { $baseDir = (Get-Location).Path }
            if (-not $baseName) { $baseName = 'certificate' }
            if (-not (Test-Path -LiteralPath $baseDir)) {
                [void][System.IO.Directory]::CreateDirectory($baseDir)
            }

            $certPem = [System.IO.Path]::Combine($baseDir, $baseName + '-cert.pem')
            $sb = New-Object System.Text.StringBuilder
            [void]$sb.Append((ConvertTo-PemCertificate $pfx.Leaf))
            foreach ($c in $pfx.Chain) { [void]$sb.Append((ConvertTo-PemCertificate $c)) }
            Write-TextFileNoBom $certPem $sb.ToString()
            Write-Log $script:Ctl.log2 (Get-CertText 'log.split.cert' $certPem) 'DarkGreen'

            $keyPem = [System.IO.Path]::Combine($baseDir, $baseName + '-key.pem')
            Write-TextFileNoBom $keyPem (ConvertTo-PemPrivateKey $pfx.Params 'Pkcs1')
            Write-Log $script:Ctl.log2 (Get-CertText 'log.split.key' $keyPem) 'DarkGreen'

            if ($script:Ctl.cbKeepBoth.Checked) {
                $derPath = [System.IO.Path]::Combine($baseDir, $baseName + '-cert.der')
                [System.IO.File]::WriteAllBytes($derPath, $pfx.Leaf.RawData)
                Write-Log $script:Ctl.log2 (Get-CertText 'log.split.der' $derPath) 'DarkGreen'
            }

            Write-Log $script:Ctl.log2 (Get-CertText 'log.split.done') 'DarkGreen'
            [void](Show-Msg (Get-CertText 'msg.split.ok.body' $certPem $keyPem) (Get-CertText 'ui.success') 'OK' 'Information')
            return
        }
    } catch {
        Write-Log $script:Ctl.log2 (Get-CertText 'err.generic' $_.Exception.Message) 'Red'
        [void](Show-Msg $_.Exception.Message (Get-CertText 'ui.failed') 'OK' 'Error')
    }
}

# ============================================================
#  构建界面
# ============================================================
function New-MainForm {
    $fontName = Get-UiFontName
    $monoName = Get-MonoFontName

    # ★ 字体家族名放到 script 作用域: 事件处理器只能用 $script:, 读不到这里的局部变量
    $script:UiFontName = $fontName
    $script:MonoFontName = $monoName

    $fontUi = New-UiFont -Family $fontName -Size 9
    $fontSmall = New-UiFont -Family $fontName -Size 8
    $fontMono = New-UiFont -Monospace -Size 8.5

    $form = New-Object System.Windows.Forms.Form
    $form.Text = (Get-CertText 'app.title.full')
    $form.Size = New-Object System.Drawing.Size(736, 1014)
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.Font = $fontUi
    $script:Form = $form

    # ---- 菜单 ----
    $menu = New-Object System.Windows.Forms.MenuStrip
    $menu.Font = $fontUi
    $langItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $langItem.Text = (Get-CertText 'app.menu.language')

    $itemZh = New-Object System.Windows.Forms.ToolStripMenuItem
    $itemZh.Text = (Get-CertText 'app.lang.zh')
    $itemZh.Checked = ((Get-CertLanguage) -eq 'zh')
    $itemZh.Add_Click({ $script:PendingLanguage = 'zh'; if ($script:Form) { $script:Form.Close() } })

    $itemEn = New-Object System.Windows.Forms.ToolStripMenuItem
    $itemEn.Text = (Get-CertText 'app.lang.en')
    $itemEn.Checked = ((Get-CertLanguage) -eq 'en')
    $itemEn.Add_Click({ $script:PendingLanguage = 'en'; if ($script:Form) { $script:Form.Close() } })

    [void]$langItem.DropDownItems.Add($itemZh)
    [void]$langItem.DropDownItems.Add($itemEn)
    [void]$menu.Items.Add($langItem)

    # 批量续期放在菜单里: 标签页 1 的按钮行已经排满, 再挤会溢出
    $toolItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $toolItem.Text = (Get-CertText 'app.menu.tools')
    $batchItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $batchItem.Text = (Get-CertText 'renew.batch.menu')
    $batchItem.Add_Click({
        try { [void](Invoke-BatchRenewDialog) }
        catch { [void](Show-Msg $_.Exception.Message (Get-CertText 'renew.batch.title') 'OK' 'Error') }
    })
    [void]$toolItem.DropDownItems.Add($batchItem)
    [void]$menu.Items.Add($toolItem)

    $aboutItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $aboutItem.Text = (Get-CertText 'app.about.title')
    $aboutItem.Add_Click({
        $body = Get-CertText 'app.about.body' (Get-CertToolVersion) (Get-PlatformLabel)
        [void](Show-Msg $body (Get-CertText 'app.about.title') 'OK' 'Information')
    })
    [void]$menu.Items.Add($aboutItem)
    $form.Controls.Add($menu)
    $form.MainMenuStrip = $menu

    # ---- 标签页 ----
    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Location = New-Object System.Drawing.Point(8, 30)
    $tabs.Size = New-Object System.Drawing.Size(704, 936)
    $form.Controls.Add($tabs)

    # ================= 标签页 1 =================
    $tab1 = New-Object System.Windows.Forms.TabPage
    $tab1.Text = '  ' + (Get-CertText 'app.title.csr') + '  '
    # 内容比窗口高 (1366x768 的本子更明显) —— 打开滚动, 别把按钮挤出屏幕
    $tab1.AutoScroll = $true
    $tabs.TabPages.Add($tab1)

    $y = 12
    $grpSubj = New-Object System.Windows.Forms.GroupBox
    $grpSubj.Text = (Get-CertText 'csr.group.subject')
    $grpSubj.Location = New-Object System.Drawing.Point(10, $y)
    $grpSubj.Size = New-Object System.Drawing.Size(676, 205)
    $tab1.Controls.Add($grpSubj)

    $grpSubj.Controls.Add((New-Label (Get-CertText 'csr.label.cn') 8 26 100 $fontUi))
    $script:Ctl.tbCN = New-TextBox 118 24 310
    $grpSubj.Controls.Add($script:Ctl.tbCN)
    $grpSubj.Controls.Add((New-Hint (Get-CertText 'csr.hint.cn') 438 27 220 $fontSmall))

    $grpSubj.Controls.Add((New-Label (Get-CertText 'csr.label.o') 8 52 100 $fontUi))
    $script:Ctl.tbO = New-TextBox 118 50 310; $grpSubj.Controls.Add($script:Ctl.tbO)
    $grpSubj.Controls.Add((New-Label (Get-CertText 'csr.label.ou') 8 78 100 $fontUi))
    $script:Ctl.tbOU = New-TextBox 118 76 310; $grpSubj.Controls.Add($script:Ctl.tbOU)
    $grpSubj.Controls.Add((New-Label (Get-CertText 'csr.label.l') 8 104 100 $fontUi))
    $script:Ctl.tbL = New-TextBox 118 102 170; $grpSubj.Controls.Add($script:Ctl.tbL)
    $grpSubj.Controls.Add((New-Label (Get-CertText 'csr.label.s') 300 104 60 $fontUi))
    $script:Ctl.tbS = New-TextBox 368 102 190; $grpSubj.Controls.Add($script:Ctl.tbS)
    $grpSubj.Controls.Add((New-Label (Get-CertText 'csr.label.c') 8 130 60 $fontUi))
    $script:Ctl.tbC = New-TextBox 118 128 60; $script:Ctl.tbC.Text = 'CN'; $grpSubj.Controls.Add($script:Ctl.tbC)
    $grpSubj.Controls.Add((New-Label (Get-CertText 'csr.label.e') 190 130 60 $fontUi))
    $script:Ctl.tbE = New-TextBox 258 128 300; $grpSubj.Controls.Add($script:Ctl.tbE)

    $script:Ctl.lblSubjectCheck = New-Object System.Windows.Forms.Label
    $script:Ctl.lblSubjectCheck.Location = New-Object System.Drawing.Point(10, 156)
    $script:Ctl.lblSubjectCheck.Size = New-Object System.Drawing.Size(656, 44)
    $script:Ctl.lblSubjectCheck.Font = $fontSmall
    $script:Ctl.lblSubjectCheck.ForeColor = [System.Drawing.Color]::DimGray
    $grpSubj.Controls.Add($script:Ctl.lblSubjectCheck)

    $y += 212
    $grpEku = New-Object System.Windows.Forms.GroupBox
    $grpEku.Text = (Get-CertText 'csr.group.eku')
    $grpEku.Location = New-Object System.Drawing.Point(10, $y)
    $grpEku.Size = New-Object System.Drawing.Size(676, 195)
    $tab1.Controls.Add($grpEku)

    $script:Ctl.EkuChecks = @{}
    $ex = 12
    $ey = 22
    foreach ($def in $script:EkuDefs) {
        $cb = New-Object System.Windows.Forms.CheckBox
        $cb.Text = (Get-CertText $def.Key) + '  ' + $def.Oid
        $cb.Location = New-Object System.Drawing.Point($ex, $ey)
        $cb.Size = New-Object System.Drawing.Size(325, 22)
        $cb.Checked = $def.Default
        $cb.Tag = $def.Oid
        $grpEku.Controls.Add($cb)
        $script:Ctl.EkuChecks[$def.Oid] = $cb
        $ey += 26
        if ($ey -gt 140) { $ey = 22; $ex = 350 }
    }
    $grpEku.Controls.Add((New-Label (Get-CertText 'csr.label.customoid') 6 165 85 $fontUi))
    $script:Ctl.tbCustomOid = New-TextBox 96 163 260
    $grpEku.Controls.Add($script:Ctl.tbCustomOid)
    $grpEku.Controls.Add((New-Hint (Get-CertText 'csr.hint.customoid') 362 166 300 $fontSmall))

    $y += 202
    $grpKu = New-Object System.Windows.Forms.GroupBox
    $grpKu.Text = (Get-CertText 'csr.group.keyusage')
    $grpKu.Location = New-Object System.Drawing.Point(10, $y)
    $grpKu.Size = New-Object System.Drawing.Size(676, 124)
    $tab1.Controls.Add($grpKu)

    $script:Ctl.KuChecks = @{}
    $kx = 12
    $ky = 22
    foreach ($name in $script:KeyUsageNames) {
        $cb = New-Object System.Windows.Forms.CheckBox
        $cb.Text = (Get-CertText ('keyusage.' + $name))
        $cb.Location = New-Object System.Drawing.Point($kx, $ky)
        $cb.Size = New-Object System.Drawing.Size(214, 22)
        $cb.Checked = $false
        $cb.Tag = $name
        $grpKu.Controls.Add($cb)
        $script:Ctl.KuChecks[$name] = $cb
        $ky += 26
        if ($ky -gt 74) { $ky = 22; $kx += 220 }
    }
    $grpKu.Controls.Add((New-Hint (Get-CertText 'csr.hint.keyusage') 12 100 640 $fontSmall))

    $y += 131
    $grpKey = New-Object System.Windows.Forms.GroupBox
    $grpKey.Text = (Get-CertText 'csr.group.key')
    $grpKey.Location = New-Object System.Drawing.Point(10, $y)
    $grpKey.Size = New-Object System.Drawing.Size(676, 128)
    $tab1.Controls.Add($grpKey)

    $grpKey.Controls.Add((New-Label (Get-CertText 'keytype.label') 8 25 74 $fontUi))
    $script:Ctl.cbKeyType = New-Object System.Windows.Forms.ComboBox
    $script:Ctl.cbKeyType.DropDownStyle = 'DropDownList'
    [void]$script:Ctl.cbKeyType.Items.AddRange(@(
        (Get-CertText 'keytype.rsa'), (Get-CertText 'keytype.ecdsa'), (Get-CertText 'keytype.mldsa'),
        (Get-CertText 'keytype.slhdsa'), (Get-CertText 'keytype.composite')))
    $script:Ctl.cbKeyType.Tag = @('rsa', 'ecdsa', 'mldsa', 'slhdsa', 'composite')
    $script:Ctl.cbKeyType.SelectedIndex = 0
    $script:Ctl.cbKeyType.Location = New-Object System.Drawing.Point(82, 23)
    $script:Ctl.cbKeyType.Size = New-Object System.Drawing.Size(140, 22)
    $grpKey.Controls.Add($script:Ctl.cbKeyType)

    # 这个标签/下拉框会随密钥类型变成「密钥长度 / 曲线 / 后量子算法」
    $script:Ctl.lbKeyDetail = New-Label (Get-CertText 'csr.label.keylen') 236 25 74 $fontUi
    $grpKey.Controls.Add($script:Ctl.lbKeyDetail)
    $script:Ctl.cbKeyDetail = New-Object System.Windows.Forms.ComboBox
    $script:Ctl.cbKeyDetail.DropDownStyle = 'DropDownList'
    [void]$script:Ctl.cbKeyDetail.Items.AddRange(@('2048', '3072', '4096'))
    $script:Ctl.cbKeyDetail.SelectedIndex = 0
    $script:Ctl.cbKeyDetail.Location = New-Object System.Drawing.Point(310, 23)
    $script:Ctl.cbKeyDetail.Size = New-Object System.Drawing.Size(160, 22)
    $grpKey.Controls.Add($script:Ctl.cbKeyDetail)

    # 老的 cbKeyLen 保留成 cbKeyDetail 的别名: 续期回填与自检里还在按"密钥位数"用它
    $script:Ctl.cbKeyLen = $script:Ctl.cbKeyDetail

    $grpKey.Controls.Add((New-Label (Get-CertText 'csr.label.hashalg') 8 54 70 $fontUi))
    $script:Ctl.cbHash = New-Object System.Windows.Forms.ComboBox
    $script:Ctl.cbHash.DropDownStyle = 'DropDownList'
    [void]$script:Ctl.cbHash.Items.AddRange(@('SHA256', 'SHA384', 'SHA512'))
    $script:Ctl.cbHash.SelectedIndex = 0
    $script:Ctl.cbHash.Location = New-Object System.Drawing.Point(82, 52)
    $script:Ctl.cbHash.Size = New-Object System.Drawing.Size(100, 22)
    $grpKey.Controls.Add($script:Ctl.cbHash)

    $script:Ctl.cbExport = New-Object System.Windows.Forms.CheckBox
    $script:Ctl.cbExport.Text = (Get-CertText 'csr.chk.exportable')
    $script:Ctl.cbExport.Location = New-Object System.Drawing.Point(230, 53)
    $script:Ctl.cbExport.Size = New-Object System.Drawing.Size(160, 22)
    $script:Ctl.cbExport.Checked = $true
    $grpKey.Controls.Add($script:Ctl.cbExport)

    $script:Ctl.cbMachine = New-Object System.Windows.Forms.CheckBox
    $script:Ctl.cbMachine.Text = (Get-CertText 'csr.chk.machine')
    $script:Ctl.cbMachine.Location = New-Object System.Drawing.Point(400, 53)
    $script:Ctl.cbMachine.Size = New-Object System.Drawing.Size(260, 22)
    $grpKey.Controls.Add($script:Ctl.cbMachine)

    $script:Ctl.cbPortable = New-Object System.Windows.Forms.CheckBox
    $script:Ctl.cbPortable.Text = (Get-CertText 'csr.chk.portable')
    $script:Ctl.cbPortable.Location = New-Object System.Drawing.Point(8, 78)
    $script:Ctl.cbPortable.Size = New-Object System.Drawing.Size(340, 22)
    $grpKey.Controls.Add($script:Ctl.cbPortable)
    $grpKey.Controls.Add((New-Hint (Get-CertText 'csr.hint.portable') 360 78 310 $fontSmall))

    $script:Ctl.cbKeyType.Add_SelectedIndexChanged({
        try {
            Update-KeyDetailItems
            $null = Update-EkuAvailability
            $null = Update-KeyUsageAvailability
        } catch { }
    })

    # certreq 不可用时只能走可移植模式
    if (-not (Test-CertReqAvailable)) {
        $script:Ctl.cbPortable.Checked = $true
        $script:Ctl.cbPortable.Enabled = $false
        $script:Ctl.cbMachine.Enabled = $false
    }
    $script:Ctl.cbPortable.Add_CheckedChanged({
        $p = $script:Ctl.cbPortable.Checked
        $script:Ctl.cbMachine.Enabled = -not $p
        $script:Ctl.cbExport.Enabled = -not $p
    })

    $y += 135
    $grpSan = New-Object System.Windows.Forms.GroupBox
    $grpSan.Text = (Get-CertText 'csr.group.san')
    $grpSan.Location = New-Object System.Drawing.Point(10, $y)
    $grpSan.Size = New-Object System.Drawing.Size(676, 155)
    $tab1.Controls.Add($grpSan)

    $grpSan.Controls.Add((New-Label (Get-CertText 'csr.label.santype') 8 25 50 $fontUi))
    $script:Ctl.cbSanType = New-Object System.Windows.Forms.ComboBox
    $script:Ctl.cbSanType.DropDownStyle = 'DropDownList'
    foreach ($st in $script:SanTypes) { [void]$script:Ctl.cbSanType.Items.Add((Get-CertText $st.LabelKey)) }
    $script:Ctl.cbSanType.SelectedIndex = 0
    $script:Ctl.cbSanType.Location = New-Object System.Drawing.Point(62, 23)
    $script:Ctl.cbSanType.Size = New-Object System.Drawing.Size(110, 22)
    $grpSan.Controls.Add($script:Ctl.cbSanType)

    $grpSan.Controls.Add((New-Label (Get-CertText 'csr.label.sanvalue') 180 25 30 $fontUi))
    $script:Ctl.tbSanVal = New-TextBox 215 23 340
    $grpSan.Controls.Add($script:Ctl.tbSanVal)

    $btnSanAdd = New-Button (Get-CertText 'ui.add') 562 21 70
    $grpSan.Controls.Add($btnSanAdd)

    $script:Ctl.lbSan = New-Object System.Windows.Forms.ListBox
    $script:Ctl.lbSan.Location = New-Object System.Drawing.Point(62, 55)
    $script:Ctl.lbSan.Size = New-Object System.Drawing.Size(493, 88)
    $grpSan.Controls.Add($script:Ctl.lbSan)

    $btnSanDel = New-Button (Get-CertText 'ui.remove') 562 55 70
    $grpSan.Controls.Add($btnSanDel)

    $y += 162
    $grpOut = New-Object System.Windows.Forms.GroupBox
    $grpOut.Text = (Get-CertText 'csr.group.out')
    $grpOut.Location = New-Object System.Drawing.Point(10, $y)
    $grpOut.Size = New-Object System.Drawing.Size(676, 78)
    $tab1.Controls.Add($grpOut)

    $grpOut.Controls.Add((New-Label (Get-CertText 'csr.label.saveas') 8 25 55 $fontUi))
    $script:Ctl.tbOut = New-TextBox 68 23 490
    $defaultOut = Join-Path (Get-DefaultOutputDirectory) 'request.req'
    $script:Ctl.tbOut.Text = $defaultOut
    $grpOut.Controls.Add($script:Ctl.tbOut)

    $btnBrowse = New-Button (Get-CertText 'ui.browse') 566 21 100
    $grpOut.Controls.Add($btnBrowse)

    $script:Ctl.cbSaveInf = New-Object System.Windows.Forms.CheckBox
    $script:Ctl.cbSaveInf.Text = (Get-CertText 'csr.chk.saveinf')
    $script:Ctl.cbSaveInf.Location = New-Object System.Drawing.Point(68, 50)
    $script:Ctl.cbSaveInf.Size = New-Object System.Drawing.Size(240, 22)
    $script:Ctl.cbSaveInf.Checked = $true
    $grpOut.Controls.Add($script:Ctl.cbSaveInf)

    $y += 85
    $btnGen = New-Object System.Windows.Forms.Button
    $btnGen.Text = (Get-CertText 'csr.btn.generate')
    $btnGen.Location = New-Object System.Drawing.Point(10, $y)
    $btnGen.Size = New-Object System.Drawing.Size(140, 32)
    $btnGen.BackColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
    $btnGen.ForeColor = [System.Drawing.Color]::White
    $btnGen.FlatStyle = 'Flat'
    $tab1.Controls.Add($btnGen)

    $btnPrev = New-Object System.Windows.Forms.Button
    $btnPrev.Text = (Get-CertText 'csr.btn.preview')
    $btnPrev.Location = New-Object System.Drawing.Point(158, $y)
    $btnPrev.Size = New-Object System.Drawing.Size(110, 32)
    $tab1.Controls.Add($btnPrev)

    $btnClear1 = New-Object System.Windows.Forms.Button
    $btnClear1.Text = (Get-CertText 'ui.clear')
    $btnClear1.Location = New-Object System.Drawing.Point(276, $y)
    $btnClear1.Size = New-Object System.Drawing.Size(80, 32)
    $tab1.Controls.Add($btnClear1)

    $btnOpen1 = New-Object System.Windows.Forms.Button
    $btnOpen1.Text = (Get-CertText 'ui.openfolder')
    $btnOpen1.Location = New-Object System.Drawing.Point(364, $y)
    $btnOpen1.Size = New-Object System.Drawing.Size(110, 32)
    $tab1.Controls.Add($btnOpen1)

    # 续期: 用已签发的证书回填本页表单 (证书里存着主题/SAN/用途/密钥长度)
    $btnRenew1 = New-Object System.Windows.Forms.Button
    $btnRenew1.Text = (Get-CertText 'renew.btn.fill')
    $btnRenew1.Location = New-Object System.Drawing.Point(482, $y)
    $btnRenew1.Size = New-Object System.Drawing.Size(200, 32)
    $tab1.Controls.Add($btnRenew1)

    $y += 40
    $grpLog1 = New-Object System.Windows.Forms.GroupBox
    $grpLog1.Text = (Get-CertText 'ui.log')
    $grpLog1.Location = New-Object System.Drawing.Point(10, $y)
    $grpLog1.Size = New-Object System.Drawing.Size(676, 104)
    $tab1.Controls.Add($grpLog1)

    $script:Ctl.log1 = New-Object System.Windows.Forms.RichTextBox
    $script:Ctl.log1.Location = New-Object System.Drawing.Point(8, 18)
    $script:Ctl.log1.Size = New-Object System.Drawing.Size(660, 80)
    $script:Ctl.log1.ReadOnly = $true
    $script:Ctl.log1.BackColor = [System.Drawing.Color]::FromArgb(250, 250, 250)
    $script:Ctl.log1.Font = $fontMono
    $script:Ctl.log1.ScrollBars = 'Vertical'
    $grpLog1.Controls.Add($script:Ctl.log1)

    # ================= 标签页 2 =================
    $tab2 = New-Object System.Windows.Forms.TabPage
    $tab2.Text = '  ' + (Get-CertText 'app.title.merge') + '  '
    $tabs.TabPages.Add($tab2)

    $y2 = 12
    $grpMode = New-Object System.Windows.Forms.GroupBox
    $grpMode.Text = (Get-CertText 'merge.group.mode')
    $grpMode.Location = New-Object System.Drawing.Point(10, $y2)
    $grpMode.Size = New-Object System.Drawing.Size(676, 196)
    $tab2.Controls.Add($grpMode)

    $script:ModeRadios = @()
    $my = 20
    for ($mi = 0; $mi -lt 4; $mi++) {
        $rb = New-Object System.Windows.Forms.RadioButton
        $rb.Text = (Get-CertText ('merge.mode.' + $mi))
        $rb.Location = New-Object System.Drawing.Point(12, $my)
        $rb.Size = New-Object System.Drawing.Size(470, 20)
        $grpMode.Controls.Add($rb)
        $script:ModeRadios += $rb

        $lb = New-Hint (Get-CertText ('merge.mode.' + $mi + '.desc')) 32 ($my + 20) 620 $fontSmall
        $lb.Size = New-Object System.Drawing.Size(620, 17)
        $grpMode.Controls.Add($lb)

        $my += 43
    }
    $script:ModeRadios[0].Checked = $true

    $y2 += 204
    $grpFiles = New-Object System.Windows.Forms.GroupBox
    $grpFiles.Text = (Get-CertText 'merge.group.files')
    $grpFiles.Location = New-Object System.Drawing.Point(10, $y2)
    $grpFiles.Size = New-Object System.Drawing.Size(676, 145)
    $tab2.Controls.Add($grpFiles)

    $grpFiles.Controls.Add((New-Label (Get-CertText 'merge.label.certfile') 8 26 80 $fontUi))
    $script:Ctl.tbCert2 = New-TextBox 90 24 470
    $grpFiles.Controls.Add($script:Ctl.tbCert2)
    $btnCert2 = New-Button (Get-CertText 'ui.browse') 570 22 95
    $grpFiles.Controls.Add($btnCert2)

    $grpFiles.Controls.Add((New-Label (Get-CertText 'merge.label.keyfile') 8 56 80 $fontUi))
    $script:Ctl.tbKey2 = New-TextBox 90 54 470
    $grpFiles.Controls.Add($script:Ctl.tbKey2)
    $btnKey2 = New-Button (Get-CertText 'ui.browse') 570 52 95
    $grpFiles.Controls.Add($btnKey2)

    $grpFiles.Controls.Add((New-Label (Get-CertText 'merge.label.pfxpwd') 8 86 80 $fontUi))
    $script:Ctl.tbPwd2 = New-TextBox 90 84 210
    $script:Ctl.tbPwd2.UseSystemPasswordChar = $true
    $grpFiles.Controls.Add($script:Ctl.tbPwd2)
    $script:Ctl.cbShowPwd = New-Object System.Windows.Forms.CheckBox
    $script:Ctl.cbShowPwd.Text = (Get-CertText 'ui.show')
    $script:Ctl.cbShowPwd.Location = New-Object System.Drawing.Point(310, 86)
    $script:Ctl.cbShowPwd.Size = New-Object System.Drawing.Size(80, 22)
    $grpFiles.Controls.Add($script:Ctl.cbShowPwd)
    $grpFiles.Controls.Add((New-Hint (Get-CertText 'merge.hint.pfxpwd') 396 88 280 $fontSmall))

    $grpFiles.Controls.Add((New-Label (Get-CertText 'merge.label.outfile') 8 114 80 $fontUi))
    $script:Ctl.tbOut2 = New-TextBox 90 112 470
    $grpFiles.Controls.Add($script:Ctl.tbOut2)
    $btnOut2 = New-Button (Get-CertText 'ui.browse') 570 110 95
    $grpFiles.Controls.Add($btnOut2)

    $y2 += 152
    $grpOpt2 = New-Object System.Windows.Forms.GroupBox
    $grpOpt2.Text = (Get-CertText 'merge.group.options')
    $grpOpt2.Location = New-Object System.Drawing.Point(10, $y2)
    $grpOpt2.Size = New-Object System.Drawing.Size(676, 86)
    $tab2.Controls.Add($grpOpt2)

    $script:Ctl.cbChain = New-Object System.Windows.Forms.CheckBox
    $script:Ctl.cbChain.Text = (Get-CertText 'merge.chk.chain')
    $script:Ctl.cbChain.Location = New-Object System.Drawing.Point(12, 22)
    $script:Ctl.cbChain.Size = New-Object System.Drawing.Size(380, 22)
    $script:Ctl.cbChain.Checked = $true
    $grpOpt2.Controls.Add($script:Ctl.cbChain)

    $script:Ctl.cbKeepBoth = New-Object System.Windows.Forms.CheckBox
    $script:Ctl.cbKeepBoth.Text = (Get-CertText 'merge.chk.der')
    $script:Ctl.cbKeepBoth.Location = New-Object System.Drawing.Point(410, 22)
    $script:Ctl.cbKeepBoth.Size = New-Object System.Drawing.Size(250, 22)
    $grpOpt2.Controls.Add($script:Ctl.cbKeepBoth)

    $script:Ctl.cbInstall = New-Object System.Windows.Forms.CheckBox
    $script:Ctl.cbInstall.Text = (Get-CertText 'merge.chk.install')
    $script:Ctl.cbInstall.Location = New-Object System.Drawing.Point(12, 50)
    $script:Ctl.cbInstall.Size = New-Object System.Drawing.Size(470, 22)
    $script:Ctl.cbInstall.Checked = $false
    $grpOpt2.Controls.Add($script:Ctl.cbInstall)
    $grpOpt2.Controls.Add((New-Hint (Get-CertText 'merge.hint.install') 486 52 180 $fontSmall))

    $y2 += 94
    $btnRun2 = New-Object System.Windows.Forms.Button
    $btnRun2.Text = (Get-CertText 'ui.run')
    $btnRun2.Location = New-Object System.Drawing.Point(10, $y2)
    $btnRun2.Size = New-Object System.Drawing.Size(120, 34)
    $btnRun2.BackColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
    $btnRun2.ForeColor = [System.Drawing.Color]::White
    $btnRun2.FlatStyle = 'Flat'
    $tab2.Controls.Add($btnRun2)

    $btnInfo2 = New-Object System.Windows.Forms.Button
    $btnInfo2.Text = (Get-CertText 'merge.btn.certinfo')
    $btnInfo2.Location = New-Object System.Drawing.Point(138, $y2)
    $btnInfo2.Size = New-Object System.Drawing.Size(120, 34)
    $tab2.Controls.Add($btnInfo2)

    $btnMatch2 = New-Object System.Windows.Forms.Button
    $btnMatch2.Text = (Get-CertText 'merge.btn.verify')
    $btnMatch2.Location = New-Object System.Drawing.Point(266, $y2)
    $btnMatch2.Size = New-Object System.Drawing.Size(120, 34)
    $tab2.Controls.Add($btnMatch2)

    $btnOpen2 = New-Object System.Windows.Forms.Button
    $btnOpen2.Text = (Get-CertText 'ui.openfolder')
    $btnOpen2.Location = New-Object System.Drawing.Point(394, $y2)
    $btnOpen2.Size = New-Object System.Drawing.Size(110, 34)
    $tab2.Controls.Add($btnOpen2)

    $btnExportKey = New-Object System.Windows.Forms.Button
    $btnExportKey.Text = (Get-CertText 'merge.btn.exportkey')
    $btnExportKey.Location = New-Object System.Drawing.Point(512, $y2)
    $btnExportKey.Size = New-Object System.Drawing.Size(150, 34)
    $tab2.Controls.Add($btnExportKey)

    $y2 += 42
    $grpLog2 = New-Object System.Windows.Forms.GroupBox
    $grpLog2.Text = (Get-CertText 'merge.group.log')
    $grpLog2.Location = New-Object System.Drawing.Point(10, $y2)
    $grpLog2.Size = New-Object System.Drawing.Size(676, 380)
    $tab2.Controls.Add($grpLog2)

    $script:Ctl.log2 = New-Object System.Windows.Forms.RichTextBox
    $script:Ctl.log2.Location = New-Object System.Drawing.Point(8, 18)
    $script:Ctl.log2.Size = New-Object System.Drawing.Size(660, 354)
    $script:Ctl.log2.ReadOnly = $true
    $script:Ctl.log2.BackColor = [System.Drawing.Color]::FromArgb(250, 250, 250)
    $script:Ctl.log2.Font = $fontMono
    $script:Ctl.log2.ScrollBars = 'Vertical'
    $grpLog2.Controls.Add($script:Ctl.log2)

    # ================= 事件 =================
    $btnSanAdd.Add_Click({
        $v = $script:Ctl.tbSanVal.Text.Trim()
        if ($v -eq '') { return }
        $idx = $script:Ctl.cbSanType.SelectedIndex
        $prefix = 'dns'
        if ($idx -ge 0 -and $idx -lt $script:SanTypes.Count) { $prefix = $script:SanTypes[$idx].Prefix }
        $entry = $prefix + '=' + $v
        [void]$script:SanEntries.Add($entry)
        [void]$script:Ctl.lbSan.Items.Add($entry)
        $script:Ctl.tbSanVal.Clear()
    })

    $btnSanDel.Add_Click({
        $i = $script:Ctl.lbSan.SelectedIndex
        if ($i -ge 0) {
            $script:SanEntries.RemoveAt($i)
            $script:Ctl.lbSan.Items.RemoveAt($i)
        }
    })

    $btnBrowse.Add_Click({
        $sfd = New-Object System.Windows.Forms.SaveFileDialog
        $sfd.Filter = 'CSR (*.req)|*.req|All files (*.*)|*.*'
        $cur = [System.IO.Path]::GetFileName($script:Ctl.tbOut.Text)
        if ($cur) { $sfd.FileName = $cur }
        $d0 = [System.IO.Path]::GetDirectoryName($script:Ctl.tbOut.Text)
        if ($d0 -and (Test-Path -LiteralPath $d0)) { $sfd.InitialDirectory = $d0 }
        if ($sfd.ShowDialog() -eq 'OK') {
            $script:OutTouched = $true
            $script:Ctl.tbOut.Text = $sfd.FileName
        }
    })

    $btnOpen1.Add_Click({
        $d = [System.IO.Path]::GetDirectoryName($script:Ctl.tbOut.Text)
        if ($d -and (Test-Path -LiteralPath $d)) { Start-Process -FilePath $d -ErrorAction SilentlyContinue }
    })

    $btnClear1.Add_Click({
        Reset-CsrForm
        Write-Log $script:Ctl.log1 (Get-CertText 'log.form.cleared') 'Gray'
    })

    # 续期回填 (处理器里只调用函数, 不碰任何局部变量)
    $btnRenew1.Add_Click({
        try { [void](Invoke-RenewFill) }
        catch { [void](Show-Msg $_.Exception.Message (Get-CertText 'renew.log.failed') 'OK' 'Error') }
    })

    # ★ 预览逻辑放在 Show-InfPreview 里: 处理器只调用函数, 不读任何局部变量
    $btnPrev.Add_Click({
        try {
            [void](Show-InfPreview)
        } catch {
            [void](Show-Msg $_.Exception.Message (Get-CertText 'msg.preview.failed') 'OK' 'Error')
        }
    })

    $btnGen.Add_Click({ Invoke-GenerateCsr })

    $script:Ctl.cbShowPwd.Add_CheckedChanged({
        $script:Ctl.tbPwd2.UseSystemPasswordChar = -not $script:Ctl.cbShowPwd.Checked
    })

    $btnCert2.Add_Click({
        $ofd = New-Object System.Windows.Forms.OpenFileDialog
        $ofd.Filter = 'Certificate (*.cer;*.crt;*.pem;*.der)|*.cer;*.crt;*.pem;*.der|PFX (*.pfx;*.p12)|*.pfx;*.p12|All files (*.*)|*.*'
        if ($ofd.ShowDialog() -eq 'OK') { $script:Ctl.tbCert2.Text = $ofd.FileName }
    })

    $btnKey2.Add_Click({
        $ofd = New-Object System.Windows.Forms.OpenFileDialog
        $ofd.Filter = 'Private key (*.key;*.pem;*.txt)|*.key;*.pem;*.txt|All files (*.*)|*.*'
        if ($ofd.ShowDialog() -eq 'OK') { $script:Ctl.tbKey2.Text = $ofd.FileName }
    })

    $btnOut2.Add_Click({
        $sfd = New-Object System.Windows.Forms.SaveFileDialog
        $sfd.Filter = 'PFX (*.pfx)|*.pfx|PEM (*.pem)|*.pem|All files (*.*)|*.*'
        $sfd.FileName = 'output.pfx'
        if ($sfd.ShowDialog() -eq 'OK') { $script:Ctl.tbOut2.Text = $sfd.FileName }
    })

    $btnOpen2.Add_Click({
        $d = [System.IO.Path]::GetDirectoryName($script:Ctl.tbOut2.Text)
        if (-not $d) { $d = [System.IO.Path]::GetDirectoryName($script:Ctl.tbCert2.Text) }
        if ($d -and (Test-Path -LiteralPath $d)) { Start-Process -FilePath $d -ErrorAction SilentlyContinue }
    })

    $btnInfo2.Add_Click({ Invoke-CertInfo })
    $btnMatch2.Add_Click({ Invoke-VerifyMatch })
    $btnExportKey.Add_Click({ Invoke-ExportKey })
    $btnRun2.Add_Click({ Invoke-MergeRun })

    $form.Add_Shown({
        Write-Log $script:Ctl.log1 (Get-CertText 'log.started') 'Navy'
        Write-Log $script:Ctl.log1 ((Get-CertText 'app.version') + ' ' + (Get-CertToolVersion) + '   ' + (Get-CertText 'log.host' $env:COMPUTERNAME $env:USERNAME (Get-PlatformLabel))) 'Gray'
        Write-Log $script:Ctl.log1 (Get-CertText 'log.hint.csr') 'Gray'
        Write-Log $script:Ctl.log1 (Get-CertText 'log.hint.store') 'Gray'
        Write-Log $script:Ctl.log1 ''

        Write-Log $script:Ctl.log2 (Get-CertText 'log.merge.help.title') 'Navy'
        Write-Log $script:Ctl.log2 ''
        Write-Log $script:Ctl.log2 (Get-CertText 'log.merge.help.0') 'DarkGreen'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.merge.help.1') 'DarkGreen'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.merge.help.2') 'DarkGreen'
        Write-Log $script:Ctl.log2 (Get-CertText 'log.merge.help.3') 'DarkGreen'
        Write-Log $script:Ctl.log2 ''
        Write-Log $script:Ctl.log2 (Get-CertText 'log.merge.help.pem') 'Gray'

        Update-SubjectCheck

        if ($SelfTest) {
            $script:SelfTestTimer = New-Object System.Windows.Forms.Timer
            $script:SelfTestTimer.Interval = 400
            $script:SelfTestTimer.Add_Tick({
                $script:SelfTestTimer.Stop()
                $script:ExitCode = Invoke-GuiSelfTest
                if ($script:Form) { $script:Form.Close() }
            })
            $script:SelfTestTimer.Start()
        }
    })

    return $form
}

# ============================================================
#  GUI 自测 (-SelfTest)
#  真正驱动界面上的代码路径: 生成 CSR -> 合并 PFX -> 拆解 -> 校验
#  返回失败个数
# ============================================================
function Invoke-GuiSelfTest {
    $fail = 0
    $lines = @()

    function Add-Result {
        param([bool]$Ok, [string]$Text)
        if ($Ok) { $script:GstLines += ('PASS  ' + $Text) }
        else { $script:GstLines += ('FAIL  ' + $Text); $script:GstFail++ }
    }

    $script:GstLines = @()
    $script:GstFail = 0
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('certtool_gui_' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($tmp)

    try {
        Add-Result (([string](Get-CertToolVersion)).Length -gt 0) 'toolkit version present'

        $tabCount = 0
        foreach ($c in $script:Form.Controls) {
            if ($c -is [System.Windows.Forms.TabControl]) { $tabCount = $c.TabPages.Count }
        }
        Add-Result ($tabCount -eq 2) ('ui has two tabs (got ' + $tabCount + ')')

        # ---- 1. 主题校验能拦住逗号 ----
        $bad = Test-SubjectFields @{ CN = 'a,b'; O = ''; OU = ''; L = ''; S = ''; C = 'CN'; E = '' }
        Add-Result ($bad.Errors.Count -gt 0) 'subject validation rejects a comma'

        # ---- 2. 可移植模式生成 CSR ----
        $script:Ctl.tbCN.Text = 'gui-selftest.example.com'
        $script:Ctl.tbO.Text = 'Self Test'
        $script:Ctl.tbC.Text = 'CN'
        $script:Ctl.cbPortable.Checked = $true
        $sanRaw = 'dns=gui-selftest.example.com'
        [void]$script:SanEntries.Add($sanRaw)
        [void]$script:Ctl.lbSan.Items.Add($sanRaw)
        $csrPath = Join-Path $tmp 'gui.req'
        $script:Ctl.tbOut.Text = $csrPath
        Invoke-GenerateCsr

        Add-Result (Test-Path -LiteralPath $csrPath) 'CSR file written'
        $keyPath = [System.IO.Path]::ChangeExtension($csrPath, '.key')
        Add-Result (Test-Path -LiteralPath $keyPath) 'private key file written'
        $blocks = @(Get-PemBlocks (Get-FileText $csrPath))
        Add-Result ($blocks.Count -eq 1) 'CSR is a single PEM block'

        # ---- 3. 用这把私钥造一张自签证书 (模拟 CA 签发) ----
        $parms = Read-PrivateKeyFile $keyPath
        $full = ($null -ne $parms.Modulus -and $null -ne $parms.D -and
                 $null -ne $parms.P -and $null -ne $parms.Q -and $null -ne $parms.DP)
        Add-Result $full 'private key file carries a complete CRT key'
        if (-not $full) { throw 'key file is incomplete: modulus/D/P/Q/DP must all be present' }

        $rsa = [System.Security.Cryptography.RSA]::Create()
        try {
            $rsa.ImportParameters($parms)
            $dnDer = New-DistinguishedNameDer @{ CN = 'gui-selftest.example.com'; O = 'Self Test'; C = 'CN' }
            $dn = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new([byte[]]$dnDer)
            $creq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                $dn, $rsa,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            # 带上 SAN + EKU, 这样这张证书才像真实签发出来的 (续期回填要从这里解)
            $creq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
                '2.5.29.17', [byte[]](New-SanExtensionDer -Entries @('dns=gui-selftest.example.com')), $false))
            $creq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
                '2.5.29.37', [byte[]](New-EkuExtensionDer -Oids @('1.3.6.1.5.5.7.3.1')), $false))
            # 密钥用法也要有, 否则续期回填那几项测不到
            $creq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
                '2.5.29.15', [byte[]](New-KeyUsageExtensionDer -Usages @('digitalSignature', 'keyEncipherment')), $true))
            $signed = $creq.CreateSelfSigned([datetime]::UtcNow.AddDays(-1), [datetime]::UtcNow.AddDays(30))
        } catch {
            $sizes = 'mod=' + $parms.Modulus.Length + ' d=' + $parms.D.Length +
                     ' p=' + $parms.P.Length + ' q=' + $parms.Q.Length
            throw ('could not rebuild RSA from the key file: ' + $_.Exception.Message + '  [' + $sizes + ']')
        } finally { try { $rsa.Dispose() } catch { } }
        $certPath = Join-Path $tmp 'gui.cer'
        Write-TextFileNoBom $certPath (ConvertTo-PemCertificate $signed)
        Add-Result (Test-Path -LiteralPath $certPath) 'test certificate written'

        # ---- 4. 合并 PFX (模式 2 = 证书 + 私钥文件) ----
        $pfxPath = Join-Path $tmp 'gui.pfx'
        $script:ModeRadios[1].Checked = $true
        $script:Ctl.tbCert2.Text = $certPath
        $script:Ctl.tbKey2.Text = $keyPath
        $script:Ctl.tbOut2.Text = $pfxPath
        $script:Ctl.tbPwd2.Text = 'selftest123'
        Invoke-MergeRun
        Add-Result (Test-Path -LiteralPath $pfxPath) 'PFX written by the merge tab'

        $back = ConvertFrom-PfxFile -Path $pfxPath -Password 'selftest123'
        Add-Result ($null -ne $back.Leaf) 'PFX re-reads with a keyed certificate'
        if ($back.Params) {
            Add-Result (Test-BytesEqual $back.Params.Modulus $parms.Modulus) 'PFX key matches the original key'
        } else {
            Add-Result $false 'PFX private key is re-exportable'
        }

        # ---- 5. 拆解 PFX (模式 4) ----
        $prefix = Join-Path $tmp 'split'
        $script:ModeRadios[3].Checked = $true
        $script:Ctl.tbCert2.Text = $pfxPath
        $script:Ctl.tbOut2.Text = $prefix
        Invoke-MergeRun
        Add-Result (Test-Path -LiteralPath ($prefix + '-cert.pem')) 'split produced a certificate'
        Add-Result (Test-Path -LiteralPath ($prefix + '-key.pem')) 'split produced a key'

        # ---- 6. 验证 / 详情 / 导出 ----
        $script:ModeRadios[0].Checked = $true
        $script:Ctl.tbCert2.Text = $certPath
        $script:Ctl.tbKey2.Text = $keyPath
        Invoke-VerifyMatch
        Add-Result ($script:Ctl.log2.Text -match '(matches|匹配)') 'verify key match reports success'

        Invoke-CertInfo
        Add-Result ($script:Ctl.log2.Text -match 'gui-selftest\.example\.com') 'certificate details render'

        Invoke-ExportKey
        $exported = Join-Path $tmp 'gui-key.pem'
        Add-Result (Test-Path -LiteralPath $exported) 'export private key wrote a file'

        # ---- 7. 双语都能取到文案 ----
        $zhOk = $false
        $enOk = $false
        Set-CertLanguage 'zh' | Out-Null
        $zhOk = ((Get-CertText 'app.title') -ne 'app.title')
        Set-CertLanguage 'en' | Out-Null
        $enOk = ((Get-CertText 'app.title') -ne 'app.title')
        Add-Result ($zhOk -and $enOk) 'both languages resolve'
        Set-CertLanguage 'zh' | Out-Null

        # ---- 8. INF 预览 (回归: 2.0.0 一按就报 Font family 为 null) ----
        $previewText = ''
        $previewOk = $true
        try { $previewText = Show-InfPreview -NoShow } catch { $previewOk = $false }
        Add-Result ($previewOk -and ($previewText.Length -gt 10)) 'INF preview builds and lays out'

        $monoFont = $null
        $fontOk = $true
        try { $monoFont = New-UiFont -Monospace -Size 10 } catch { $fontOk = $false }
        Add-Result ($fontOk -and $monoFont -and $monoFont.Name -and $monoFont.Size -eq 10) `
                   ('preview font resolves to "' + $(if ($monoFont) { $monoFont.Name } else { '<null>' }) + '"')
        if ($monoFont) { $monoFont.Dispose() }

        # 空家族名也必须能拿到字体 (曾经把 $null 传进 Font 构造函数)
        $fallbackFont = $null
        $fallbackOk = $true
        try { $fallbackFont = New-UiFont -Family '' -Size 9 } catch { $fallbackOk = $false }
        Add-Result ($fallbackOk -and $fallbackFont -and $fallbackFont.Name) 'empty font family falls back safely'
        if ($fallbackFont) { $fallbackFont.Dispose() }

        # ---- 9. 续期: 从已签发证书反解申请信息 (新增功能) ----
        $prof = $null
        $profOk = $true
        try { $prof = Get-CertificateProfile (Get-CertificateFromFile $certPath) } catch { $profOk = $false }
        Add-Result ($profOk -and $prof -and $prof.Fields.CN -eq 'gui-selftest.example.com' -and
                    @($prof.San).Count -eq 1 -and $prof.KeySize -ge 2048) `
                   ('renew: cert profile reads subject and SAN (' +
                    $(if ($prof) { $prof.Fields.CN + ', san=' + @($prof.San).Count + ', ' + $prof.KeySize + ' bit' } else { '<null>' }) + ')')
        Add-Result ($profOk -and $prof -and ((Get-CertificateProfileText $prof) -split "`n").Count -ge 3) `
                   'renew: profile summary is multi-line'

        # 回填表单: 清空 -> 按证书填 -> CN 最后写
        $fillOk = $true
        try { [void](Import-CertToCsrForm -Path $certPath) } catch { $fillOk = $false }
        Add-Result ($fillOk -and $script:Ctl.tbCN.Text -eq 'gui-selftest.example.com' -and
                    $script:Ctl.tbC.Text -eq 'CN' -and $script:Ctl.lbSan.Items.Count -eq 1 -and
                    $script:Ctl.tbSanVal.Text -eq '' -and $script:Ctl.tbCustomOid.Text -eq '') `
                   ('renew: form filled from cert (CN=' + $script:Ctl.tbCN.Text +
                    ', san=' + $script:Ctl.lbSan.Items.Count + ')')

        # PFX 走密码路径, 主题应与同源证书一致
        $pfxFillOk = $true
        try { [void](Import-CertToCsrForm -Path $pfxPath -Password 'selftest123') } catch { $pfxFillOk = $false }
        Add-Result ($pfxFillOk -and $script:Ctl.tbCN.Text -eq 'gui-selftest.example.com') `
                   'renew: form filled from pfx'

        # 回填后清空必须干净 (清空按钮复用的就是 Reset-CsrForm)
        Reset-CsrForm
        Add-Result ($script:Ctl.tbCN.Text -eq '' -and $script:Ctl.lbSan.Items.Count -eq 0 -and
                    $script:SanEntries.Count -eq 0 -and $script:Ctl.tbC.Text -eq 'CN') `
                   'renew: reset clears the form'

        # ---- 10. 批量续期: 扫一个目录, 每张证书出一份续期 CSR ----
        $batchSrc = Join-Path $tmp 'batchsrc'
        $batchOut = Join-Path $tmp 'batchout'
        [void][System.IO.Directory]::CreateDirectory($batchSrc)
        Copy-Item -LiteralPath $certPath -Destination (Join-Path $batchSrc 'one.cer')
        Copy-Item -LiteralPath $pfxPath  -Destination (Join-Path $batchSrc 'two.pfx')
        # 私钥文件要被跳过, 坏证书只记一行失败
        Write-TextFileNoBom (Join-Path $batchSrc 'server.key') "-----BEGIN PRIVATE KEY-----`r`nAAAA`r`n-----END PRIVATE KEY-----`r`n"
        Write-TextFileNoBom (Join-Path $batchSrc 'broken.cer') "-----BEGIN CERTIFICATE-----`r`nAAAA`r`n-----END CERTIFICATE-----`r`n"

        $batchResults = @()
        $batchOk = $true
        try {
            $batchResults = @(Invoke-BatchRenewDialog -Path $batchSrc -OutDirectory $batchOut `
                                                      -Password 'selftest123' -NoShow)
        } catch { $batchOk = $false }
        $batchRenewed = @($batchResults | Where-Object { $_.Status -eq 'renewed' }).Count
        $batchDup     = @($batchResults | Where-Object { $_.Status -eq 'duplicate' }).Count
        $batchFailed  = @($batchResults | Where-Object { $_.Status -eq 'failed' }).Count
        # one.cer 与 two.pfx 是同一张证书 -> 只续一次, 第二个判重复
        Add-Result ($batchOk -and $batchRenewed -eq 1 -and $batchDup -eq 1 -and $batchFailed -eq 1) `
                   ('renew-batch: one pass over a folder (' + $batchRenewed + ' renewed, ' +
                    $batchDup + ' duplicate, ' + $batchFailed + ' failed)')

        $batchCsrs   = @(Get-ChildItem -LiteralPath $batchOut -Filter '*.csr' -ErrorAction SilentlyContinue)
        $batchKeys   = @(Get-ChildItem -LiteralPath $batchOut -Filter '*.key' -ErrorAction SilentlyContinue)
        $batchReport = Join-Path $batchOut 'renew-report.csv'
        Add-Result ($batchCsrs.Count -eq 1 -and $batchKeys.Count -eq 1 -and (Test-Path -LiteralPath $batchReport)) `
                   ('renew-batch: csr, key and CSV report written (' + $batchCsrs.Count + ' csr, ' +
                    $batchKeys.Count + ' key)')

        Add-Result (@($batchResults | Where-Object { $_.Source -like '*server.key' }).Count -eq 0) `
                   'renew-batch: private key file is not treated as a certificate'

        # ---- 11. 密钥用法: 勾选 -> 扩展 -> 回填 (新增功能) ----
        Reset-CsrForm
        $script:Ctl.KuChecks['digitalSignature'].Checked = $true
        $script:Ctl.KuChecks['keyEncipherment'].Checked  = $true
        $kus = @(Get-SelectedKeyUsages)
        $kuHex = ((New-KeyUsageExtensionDer -Usages $kus) | ForEach-Object { $_.ToString('X2') }) -join ' '
        Add-Result ($kus.Count -eq 2 -and $kuHex -eq '03 02 05 A0') `
                   ('key usage: checkboxes map to bits (' + $kuHex + ')')

        # 复用同一张自签证书: 回填时要把勾选恢复成证书里的两个位
        $kuFillOk = $true
        try { [void](Import-CertToCsrForm -Path $certPath) } catch { $kuFillOk = $false }
        $kuChecked = @($script:KeyUsageNames | Where-Object { $script:Ctl.KuChecks[$_].Checked })
        Add-Result ($kuFillOk -and $kuChecked.Count -eq 2 -and ($kuChecked -contains 'digitalSignature') -and
                    ($kuChecked -contains 'keyEncipherment')) `
                   ('key usage: form filled from cert (' + ($kuChecked -join ',') + ')')

        # 选了密钥用法就必须走 .NET 后端 (certreq 写不了这个扩展), CSR 里要真有 2.5.29.15
        $kuCsr = Join-Path $tmp 'ku.csr'
        $script:Ctl.tbCN.Text = 'ku-selftest.example.com'
        $script:Ctl.tbOut.Text = $kuCsr
        $script:Ctl.cbPortable.Checked = $false
        Invoke-GenerateCsr
        $kuText = ''
        if (Test-Path -LiteralPath $kuCsr) {
            $kuBlock = @(Get-PemBlocks (Get-Content -LiteralPath $kuCsr -Raw))[0]
            if ($kuBlock) { $kuText = Get-CsrSummaryText ([Convert]::FromBase64String($kuBlock.Base64)) }
        }
        Add-Result ($kuText -match '2\.5\.29\.15') 'key usage: generated CSR carries the extension'

        Reset-CsrForm
        $kuAfterReset = @($script:KeyUsageNames | Where-Object { $script:Ctl.KuChecks[$_].Checked })
        Add-Result ($kuAfterReset.Count -eq 0) 'key usage: reset clears the checkboxes'

        # 密钥类型: 下拉框切换后, 右边的细节下拉框要跟着换 (位数 / 曲线 / 算法)
        $script:Ctl.cbKeyType.SelectedIndex = 1
        Update-KeyDetailItems
        $kpEc = Get-SelectedKeyParams
        $ecItems = @($script:Ctl.cbKeyDetail.Items | ForEach-Object { [string]$_ })
        Add-Result (($kpEc.KeyType -eq 'ecdsa') -and ($kpEc.Label -eq 'ECDSA P-256') -and
                    ($ecItems.Count -eq 3) -and ($ecItems -contains 'P384')) 'key type: choosing ECDSA switches to curves'

        $script:Ctl.cbKeyType.SelectedIndex = 0
        Update-KeyDetailItems
        $null = Update-EkuAvailability
        $null = Update-KeyUsageAvailability
        $kpRsa = Get-SelectedKeyParams
        $rsaItems = @($script:Ctl.cbKeyDetail.Items | ForEach-Object { [string]$_ })
        Add-Result (($kpRsa.KeyType -eq 'rsa') -and ($kpRsa.Label -eq 'RSA 2048-bit') -and
                    ($rsaItems -contains '4096')) 'key type: switching back restores RSA sizes'

        $script:Ctl.cbKeyType.SelectedIndex = 1
        $scCheck = $script:Ctl.EkuChecks['1.3.6.1.4.1.311.20.2.2']
        $keCheck = $script:Ctl.KuChecks['keyEncipherment']
        
Add-Result ((-not $scCheck.Enabled) -and (-not $scCheck.Checked) -and (-not $keCheck.Enabled) -and
        
            $script:Ctl.EkuChecks['1.3.6.1.5.5.7.3.2'].Enabled) 'usages that need RSA are disabled for ECDSA'
        $script:Ctl.cbKeyType.SelectedIndex = 0
        
Add-Result ($scCheck.Enabled -and $keCheck.Enabled) 'usages come back when RSA is chosen'
    } catch {
        Add-Result $false ('unexpected error: ' + $_.Exception.Message)
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    foreach ($l in $script:GstLines) {
        if ($l.StartsWith('PASS')) { Write-Host $l -ForegroundColor Green } else { Write-Host $l -ForegroundColor Red }
    }
    Write-Host ('RESULT: {0} passed, {1} failed' -f ($script:GstLines.Count - $script:GstFail), $script:GstFail) `
        -ForegroundColor $(if ($script:GstFail -eq 0) { 'Green' } else { 'Red' })
    return $script:GstFail
}

# ============================================================
#  启动
# ============================================================
$script:ExitCode = 0
while ($true) {
    if ($script:PendingLanguage) {
        $lang = $script:PendingLanguage
        $script:PendingLanguage = $null
        Set-CertLanguage $lang | Out-Null
    }

    $script:Form = New-MainForm
    [void]$script:Form.ShowDialog()
    $script:Form.Dispose()
    $script:Form = $null

    if (-not $script:PendingLanguage) { break }
    if ($SelfTest) { break }
}

if ($SelfTest) { exit 0 }
exit $script:ExitCode
