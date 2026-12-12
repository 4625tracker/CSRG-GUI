# ============================================================
#  CertCore.ps1  —  跨平台证书 / 密钥核心库
#  ------------------------------------------------------------
#  纯 .NET 实现, 不依赖 certreq / openssl / 平台证书存储。
#  在 Windows PowerShell 5.1 (.NET Framework 4.8) 与
#  PowerShell 7+ (.NET 6/8/10, Windows / Linux / macOS) 上均可运行。
#
#  上层调用者:  CertHelper.ps1 (加载器) -> CertToolkit.ps1 (GUI)
#                                       -> csrtool.ps1     (CLI)
# ============================================================

# i18n 是硬依赖; 允许单独引用本文件时自动补载
if (-not (Get-Command Get-CertText -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot 'CertI18n.ps1')
}

$script:CertToolVersion = '2.5.0'

# ------------------------------------------------------------
#  平台 / 运行时探测
# ------------------------------------------------------------
function Test-IsCoreEdition {
    return ([string]$PSVersionTable.PSEdition -eq 'Core')
}

function Test-IsWindowsHost {
    if (Test-IsCoreEdition) { return [bool]$IsWindows }
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

function Get-CertToolVersion { return $script:CertToolVersion }

function Get-PlatformLabel {
    if (Test-IsWindowsHost) { $os = 'Windows' }
    elseif ($IsMacOS) { $os = 'macOS' }
    elseif ($IsLinux) { $os = 'Linux' }
    else { $os = [System.Environment]::OSVersion.Platform.ToString() }
    $ed = if (Test-IsCoreEdition) { 'PowerShell ' + $PSVersionTable.PSVersion } else { 'Windows PowerShell ' + $PSVersionTable.PSVersion }
    return "$os / $ed"
}

# ------------------------------------------------------------
#  通用工具
# ------------------------------------------------------------
function Test-BytesEqual {
    param([byte[]]$A, [byte[]]$B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    if ($A.Length -ne $B.Length) { return $false }
    for ($i = 0; $i -lt $A.Length; $i++) { if ($A[$i] -ne $B[$i]) { return $false } }
    return $true
}

function Test-BigIntegerEqual {
    <# 比较两个大整数 (byte[] 大端) 是否等值, 忽略前导 0x00。
       DER INTEGER 用的是"最短编码", 而 RSAParameters 里的 D/P/Q 有时会带前导
       0x00 补齐长度 —— 直接逐字节比较会在 1/256 的密钥上假失败 (CI 里偶发)。 #>
    param([byte[]]$A, [byte[]]$B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    $ia = 0
    while ($ia -lt ($A.Length - 1) -and $A[$ia] -eq 0) { $ia++ }
    $ib = 0
    while ($ib -lt ($B.Length - 1) -and $B[$ib] -eq 0) { $ib++ }
    $la = $A.Length - $ia
    $lb = $B.Length - $ib
    if ($la -ne $lb) { return $false }
    for ($i = 0; $i -lt $la; $i++) { if ($A[$ia + $i] -ne $B[$ib + $i]) { return $false } }
    return $true
}

function Join-Bytes {
    <# 把若干 byte[] 拼成一个 byte[]。
       ★ 参数刻意用 [object[]] 而不是 [byte[][]]:
         PowerShell 在 @(...) 里会自动展开嵌套数组, 甚至把 byte[] 拆成单个 byte;
         这里递归规范化, 无论传进来的是 byte / byte[] / 混合数组都能拼对。 #>
    param([object[]]$Parts)

    $acc = New-Object System.Collections.Generic.List[byte]
    Add-BytesInto $acc $Parts
    return ,([byte[]]$acc.ToArray())
}

function Add-BytesInto {
    param($Acc, $Item)
    if ($null -eq $Item) { return }
    if ($Item -is [byte[]]) {
        foreach ($b in $Item) { $Acc.Add($b) }
        return
    }
    if ($Item -is [byte]) { $Acc.Add($Item); return }
    if ($Item -is [char]) { $Acc.Add([byte][int]$Item); return }
    if ($Item -is [int] -or $Item -is [long] -or $Item -is [uint32]) { $Acc.Add([byte]$Item); return }
    if ($Item -is [System.Collections.IEnumerable] -and -not ($Item -is [string])) {
        foreach ($x in $Item) { Add-BytesInto $Acc $x }
        return
    }
    foreach ($b in [byte[]]$Item) { $Acc.Add($b) }
}

function Get-FileText {
    <# 读取文本文件; 自动跳过 UTF-8 BOM, 对二进制内容容错 #>
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    return (Get-BytesAsText $bytes)
}

function Get-BytesAsText {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        return [System.Text.Encoding]::UTF8.GetString($Bytes, 3, $Bytes.Length - 3)
    }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2)
    }
    try { return (New-Object System.Text.UTF8Encoding($false, $true)).GetString($Bytes) }
    catch { return [System.Text.Encoding]::ASCII.GetString($Bytes) }
}

function Write-TextFileNoBom {
    param([string]$Path, [string]$Text)
    $dir = [System.IO.Path]::GetDirectoryName($Path)
    if ($dir -and -not [System.IO.Directory]::Exists($dir)) {
        [void][System.IO.Directory]::CreateDirectory($dir)
    }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# ------------------------------------------------------------
#  ASN.1 DER 读取
# ------------------------------------------------------------
function Read-DerElement {
    param([byte[]]$Data, [ref]$Pos)
    $p = $Pos.Value
    if ($p -ge $Data.Length) { throw (Get-CertText 'err.der.overflow') }
    $tag = $Data[$p]; $p++
    if ($p -ge $Data.Length) { throw (Get-CertText 'err.der.overflow') }
    $len = $Data[$p]; $p++
    if ($len -band 0x80) {
        $n = $len -band 0x7F
        if ($n -gt 4) { throw (Get-CertText 'err.der.length.too.long') }
        $len = 0
        for ($i = 0; $i -lt $n; $i++) {
            if ($p -ge $Data.Length) { throw (Get-CertText 'err.der.overflow') }
            $len = ($len -shl 8) -bor $Data[$p]; $p++
        }
    }
    if (($p + $len) -gt $Data.Length) { throw (Get-CertText 'err.der.content.overflow') }
    $val = New-Object byte[] $len
    [System.Array]::Copy($Data, $p, $val, 0, $len)
    $Pos.Value = $p + $len
    return [PSCustomObject]@{ Tag = $tag; Length = $len; Value = $val }
}

function ConvertFrom-DerInteger {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return ,([byte[]]@(0)) }
    $i = 0
    while ($i -lt ($Bytes.Length - 1) -and $Bytes[$i] -eq 0) { $i++ }
    $out = New-Object byte[] ($Bytes.Length - $i)
    [System.Array]::Copy($Bytes, $i, $out, 0, $out.Length)
    return ,$out
}

# ------------------------------------------------------------
#  ASN.1 DER 构造
# ------------------------------------------------------------
function ConvertTo-DerLength {
    param([int]$Len)
    if ($Len -lt 0x80) { return ,([byte[]]@($Len)) }
    $bytes = New-Object System.Collections.Generic.List[byte]
    $v = $Len
    while ($v -gt 0) { $bytes.Insert(0, [byte]($v -band 0xFF)); $v = $v -shr 8 }
    $head = New-Object System.Collections.Generic.List[byte]
    $head.Add([byte](0x80 -bor $bytes.Count))
    foreach ($b in $bytes) { $head.Add($b) }
    return ,([byte[]]$head.ToArray())
}

function ConvertTo-DerInteger {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { $Bytes = [byte[]]@(0) }
    $i = 0
    while ($i -lt ($Bytes.Length - 1) -and $Bytes[$i] -eq 0) { $i++ }
    $v = New-Object byte[] ($Bytes.Length - $i)
    [System.Array]::Copy($Bytes, $i, $v, 0, $v.Length)
    if ($v[0] -band 0x80) {
        $tmp = New-Object byte[] ($v.Length + 1)
        [System.Array]::Copy($v, 0, $tmp, 1, $v.Length)
        $v = $tmp
    }
    return ,(Join-Bytes @([byte[]]@(0x02), (ConvertTo-DerLength $v.Length), $v))
}

function ConvertTo-DerSequence {
    param([object[]]$Parts)
    $body = Join-Bytes $Parts
    return ,(Join-Bytes @([byte[]]@(0x30), (ConvertTo-DerLength $body.Length), $body))
}

function ConvertTo-DerOid {
    param([string]$Oid)
    $text = ([string]$Oid).Trim()
    if ($text -notmatch '^\d+(\.\d+)+$') { throw (Get-CertText 'err.oid.invalid' $text) }
    $parts = $text.Split('.')
    $first = [int]$parts[0]
    $second = [int]$parts[1]
    if ($first -lt 0 -or $first -gt 2) { throw (Get-CertText 'err.oid.invalid' $text) }
    if ($second -lt 0 -or $second -gt 39) { throw (Get-CertText 'err.oid.invalid' $text) }

    $body = New-Object System.Collections.Generic.List[byte]
    $body.Add([byte](($first * 40) + $second))
    for ($i = 2; $i -lt $parts.Length; $i++) {
        $v = [uint64]$parts[$i]
        if ($v -eq 0) { $body.Add([byte]0); continue }
        $stack = New-Object System.Collections.Generic.List[byte]
        while ($v -gt 0) { $stack.Insert(0, [byte]($v -band 0x7F)); $v = $v -shr 7 }
        for ($j = 0; $j -lt $stack.Count - 1; $j++) { $stack[$j] = [byte]($stack[$j] -bor 0x80) }
        foreach ($b in $stack) { $body.Add($b) }
    }
    $arr = [byte[]]$body.ToArray()
    return ,(Join-Bytes @([byte[]]@(0x06), (ConvertTo-DerLength $arr.Length), $arr))
}

function ConvertTo-DerString {
    <# 生成字符串类型 TLV。
       Tag: 0x0C = UTF8String, 0x13 = PrintableString, 0x16 = IA5String,
            外加 0x81/0x82/0x86 等隐式标签的 GeneralName 分支。 #>
    param([string]$Text, [byte]$Tag = 0x0C)
    $value = if ($null -eq $Text) { '' } else { [string]$Text }
    $enc = switch ($Tag) {
        0x13 { [System.Text.Encoding]::ASCII }
        0x16 { [System.Text.Encoding]::ASCII }
        0x81 { [System.Text.Encoding]::ASCII }
        0x82 { [System.Text.Encoding]::ASCII }
        0x86 { [System.Text.Encoding]::ASCII }
        default { New-Object System.Text.UTF8Encoding($false) }
    }
    $b = $enc.GetBytes($value)
    return ,(Join-Bytes @([byte[]]@($Tag), (ConvertTo-DerLength $b.Length), $b))
}

# ------------------------------------------------------------
#  可分辨名称 (DN) 构造 —— 自己做 DER, 避免各平台解析差异
# ------------------------------------------------------------
$script:DnAttributes = @(
    @{ Key = 'C';  Oid = '2.5.4.6';               Tag = 0x13 },
    @{ Key = 'S';  Oid = '2.5.4.8';               Tag = 0x0C },
    @{ Key = 'L';  Oid = '2.5.4.7';               Tag = 0x0C },
    @{ Key = 'O';  Oid = '2.5.4.10';              Tag = 0x0C },
    @{ Key = 'OU'; Oid = '2.5.4.11';              Tag = 0x0C },
    @{ Key = 'CN'; Oid = '2.5.4.3';               Tag = 0x0C },
    @{ Key = 'E';  Oid = '1.2.840.113549.1.9.1';  Tag = 0x16 }
)

function New-DistinguishedNameDer {
    param([hashtable]$Fields)
    $rdns = @()
    foreach ($attr in $script:DnAttributes) {
        $v = [string]$Fields[$attr.Key]
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        $atvBody = Join-Bytes @((ConvertTo-DerOid $attr.Oid), (ConvertTo-DerString $v.Trim() $attr.Tag))
        $atv = Join-Bytes @([byte[]]@(0x30), (ConvertTo-DerLength $atvBody.Length), $atvBody)
        $set = Join-Bytes @([byte[]]@(0x31), (ConvertTo-DerLength $atv.Length), $atv)
        $rdns += , $set
    }
    if ($rdns.Count -eq 0) { throw (Get-CertText 'err.dn.empty') }
    $body = Join-Bytes $rdns
    return ,(Join-Bytes @([byte[]]@(0x30), (ConvertTo-DerLength $body.Length), $body))
}

function Get-DistinguishedNameText {
    <# 把字段拼成 RFC2253 风格的可读字符串 (仅用于显示) #>
    param([hashtable]$Fields)
    $parts = @()
    foreach ($attr in $script:DnAttributes) {
        $v = [string]$Fields[$attr.Key]
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        $parts += ($attr.Key + '=' + $v.Trim())
    }
    return ($parts -join ', ')
}

# ------------------------------------------------------------
#  主题备用名称 SAN (2.5.29.17) —— 手写 DER, 全平台一致
# ------------------------------------------------------------
function ConvertTo-DerIpAddress {
    param([string]$Ip)
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse(([string]$Ip).Trim(), [ref]$addr)) {
        throw (Get-CertText 'err.san.ip' $Ip)
    }
    $b = $addr.GetAddressBytes()
    return ,(Join-Bytes @([byte[]]@(0x87), (ConvertTo-DerLength $b.Length), $b))
}

function ConvertTo-DerUpnOtherName {
    <# otherName [0] { type-id 1.3.6.1.4.1.311.20.2.3, value [0] UTF8String } #>
    param([string]$Upn)
    $oid  = ConvertTo-DerOid '1.3.6.1.4.1.311.20.2.3'
    $str  = ConvertTo-DerString $Upn 0x0C
    $wrap = Join-Bytes @([byte[]]@(0xA0), (ConvertTo-DerLength $str.Length), $str)
    $seqBody = Join-Bytes @($oid, $wrap)
    $seq = Join-Bytes @([byte[]]@(0x30), (ConvertTo-DerLength $seqBody.Length), $seqBody)
    return ,(Join-Bytes @([byte[]]@(0xA0), (ConvertTo-DerLength $seq.Length), $seq))
}

function New-SanExtensionDer {
    <# 输入形如 dns=a.com / ipaddress=1.2.3.4 / email=a@b.c / upn=user@dom / URL=https://...
       输出 GeneralNames 的 DER (extension 的 extnValue 内容) #>
    param([string[]]$Entries)
    $names = @()
    foreach ($raw in @($Entries)) {
        $s = ([string]$raw).Trim()
        if ($s -eq '') { continue }
        $i = $s.IndexOf('=')
        if ($i -lt 1) { throw (Get-CertText 'err.san.format' $s) }
        $type = $s.Substring(0, $i).Trim().ToLowerInvariant()
        $val  = $s.Substring($i + 1).Trim()
        if ($val -eq '') { throw (Get-CertText 'err.san.value.empty' $s) }
        switch ($type) {
            'dns'       { $names += , (ConvertTo-DerString $val 0x82) }
            'email'     { $names += , (ConvertTo-DerString $val 0x81) }
            'url'       { $names += , (ConvertTo-DerString $val 0x86) }
            'uri'       { $names += , (ConvertTo-DerString $val 0x86) }
            'ipaddress' { $names += , (ConvertTo-DerIpAddress $val) }
            'ip'        { $names += , (ConvertTo-DerIpAddress $val) }
            'upn'       { $names += , (ConvertTo-DerUpnOtherName $val) }
            default     { throw (Get-CertText 'err.san.type' $type) }
        }
    }
    if ($names.Count -eq 0) { return $null }
    $body = Join-Bytes $names
    return ,(Join-Bytes @([byte[]]@(0x30), (ConvertTo-DerLength $body.Length), $body))
}

function New-EkuExtensionDer {
    <# EnhancedKeyUsage ::= SEQUENCE OF KeyPurposeId(OID) #>
    param([string[]]$Oids)
    $ids = @()
    foreach ($o in @($Oids)) {
        $s = ([string]$o).Trim()
        if ($s -eq '') { continue }
        $ids += , (ConvertTo-DerOid $s)
    }
    if ($ids.Count -eq 0) { return $null }
    $body = Join-Bytes $ids
    return ,(Join-Bytes @([byte[]]@(0x30), (ConvertTo-DerLength $body.Length), $body))
}

# ------------------------------------------------------------
#  密钥用法 (KeyUsage, 2.5.29.15) —— BIT STRING
#  ------------------------------------------------------------
#  与 EKU 的区别(老被搞混):
#      KeyUsage  = 这把"钥匙"允许干什么   (签名 / 加密 / 签证书 ...)
#      EKU       = 这张"证书"允许用在什么场合 (服务器登录 / 客户端登录 ...)
#  位序按 RFC 5280: bit0 = 最高位(0x80), 名字用 RFC 里的驼峰写法。
$script:KeyUsageDefs = @(
    @{ Name = 'digitalSignature';  Bit = 0 },
    @{ Name = 'contentCommitment'; Bit = 1 },
    @{ Name = 'keyEncipherment';   Bit = 2 },
    @{ Name = 'dataEncipherment';  Bit = 3 },
    @{ Name = 'keyAgreement';      Bit = 4 },
    @{ Name = 'keyCertSign';       Bit = 5 },
    @{ Name = 'cRLSign';           Bit = 6 },
    @{ Name = 'encipherOnly';      Bit = 7 },
    @{ Name = 'decipherOnly';      Bit = 8 }
)

# ------------------------------------------------------------
#  用途 (EKU / KeyUsage) 与密钥类型的兼容性
#  只列"事实上用不了"的组合, 其余一律允许:
#   - 智能卡登录 1.3.6.1.4.1.311.20.2.2: Windows 的 smart card logon 走 RSA
#   - keyEncipherment / dataEncipherment: RFC 5480 规定 EC 密钥不能用于加密
# ------------------------------------------------------------
$script:EkuKeyTypeRules = @{
    '1.3.6.1.4.1.311.20.2.2' = @('rsa')
}
$script:KeyUsageKeyTypeRules = @{
    'keyEncipherment'  = @('rsa')
    'dataEncipherment' = @('rsa')
}

function Get-EkuAllowedKeyTypes {
    <# 返回该 EKU 允许的密钥类型; $null 表示不限制 #>
    param([string]$Oid)
    $o = ([string]$Oid).Trim()
    if ($script:EkuKeyTypeRules.ContainsKey($o)) { return $script:EkuKeyTypeRules[$o] }
    return $null
}

function Get-KeyUsageAllowedKeyTypes {
    param([string]$Name)
    $n = [string]$Name
    if ($script:KeyUsageKeyTypeRules.ContainsKey($n)) { return $script:KeyUsageKeyTypeRules[$n] }
    return $null
}

function Test-EkuAllowedForKeyType {
    param([string]$Oid, [string]$KeyType)
    $allow = Get-EkuAllowedKeyTypes $Oid
    if (-not $allow) { return $true }
    return ($allow -contains ([string]$KeyType))
}

function Test-KeyUsageAllowedForKeyType {
    param([string]$Name, [string]$KeyType)
    $allow = Get-KeyUsageAllowedKeyTypes $Name
    if (-not $allow) { return $true }
    return ($allow -contains ([string]$KeyType))
}

function Get-KeyUsageNameList {
    return @($script:KeyUsageDefs | ForEach-Object { $_.Name })
}

function Resolve-KeyUsageNames {
    <# 用户输入的名字 -> 规范名字 (顺序保持输入顺序, 去重)。
       容错: 忽略大小写 / - / _ / 空格; 常见别名也认;
       传 none 表示"不要这个扩展"(返回空数组)。 #>
    param([string[]]$Usages)
    $out = @()
    foreach ($raw in @($Usages)) {
        $s = ([string]$raw).Trim()
        if ($s -eq '') { continue }
        $key = $s.ToLowerInvariant() -replace '[\s_\-]', ''
        if ($key -eq 'none' -or $key -eq 'off') { return @() }
        $hit = $null
        foreach ($def in $script:KeyUsageDefs) {
            if ($def.Name.ToLowerInvariant() -eq $key) { $hit = $def.Name; break }
        }
        if (-not $hit) {
            switch ($key) {
                'nonrepudiation' { $hit = 'contentCommitment' }
                'crl'            { $hit = 'cRLSign' }
                'certsign'       { $hit = 'keyCertSign' }
                'signature'      { $hit = 'digitalSignature' }
                'digitalsig'     { $hit = 'digitalSignature' }
            }
        }
        if (-not $hit) { throw (Get-CertText 'err.keyusage.unknown' $s) }
        if ($out -notcontains $hit) { $out += $hit }
    }
    if (($out -contains 'encipherOnly' -or $out -contains 'decipherOnly') -and $out -notcontains 'keyAgreement') {
        # RFC 5280: 这两个位只有在 keyAgreement 也置位时才有意义
        throw (Get-CertText 'err.keyusage.encipher')
    }
    return $out
}

function New-KeyUsageExtensionDer {
    <# 位名数组 -> KeyUsage 扩展的 DER (extnValue 内容, 即 BIT STRING 的 TLV)
       编码规则: 有效位之后的补零要记进 unused-bits, 否则 ASN.1 不合法。 #>
    param([string[]]$Usages)
    $names = @(Resolve-KeyUsageNames $Usages)
    if ($names.Count -eq 0) { return $null }

    $maxBit = 0
    foreach ($n in $names) {
        foreach ($def in $script:KeyUsageDefs) {
            if ($def.Name -eq $n -and $def.Bit -gt $maxBit) { $maxBit = $def.Bit }
        }
    }
    $totalBits = $maxBit + 1
    $byteCount = [int][Math]::Ceiling($totalBits / 8.0)
    $unused    = ($byteCount * 8) - $totalBits

    $bytes = New-Object byte[] $byteCount
    foreach ($n in $names) {
        foreach ($def in $script:KeyUsageDefs) {
            if ($def.Name -ne $n) { continue }
            $idx = [int][Math]::Floor($def.Bit / 8)
            $pos = 7 - ($def.Bit % 8)
            $bytes[$idx] = $bytes[$idx] -bor [byte](1 -shl $pos)
        }
    }
    $payload = Join-Bytes @([byte[]]@([byte]$unused), $bytes)
    return ,(Join-Bytes @([byte[]]@(0x03), (ConvertTo-DerLength $payload.Length), $payload))
}

function ConvertFrom-KeyUsageDer {
    <# KeyUsage 扩展的 DER -> 位名数组 (按位序)。解析不了返回空数组。 #>
    param([byte[]]$Der)
    $out = @()
    if ($null -eq $Der -or $Der.Length -lt 3) { return $out }
    try {
        $p = 0
        $el = Read-DerElement $Der ([ref]$p)
        if ($el.Tag -ne 0x03 -or $el.Value.Length -lt 2) { return $out }
        $unused = [int]$el.Value[0]
        if ($unused -lt 0 -or $unused -gt 7) { return $out }
        $body = New-Object byte[] ($el.Value.Length - 1)
        [Array]::Copy($el.Value, 1, $body, 0, $body.Length)
        $meaningful = ($body.Length * 8) - $unused
        foreach ($def in $script:KeyUsageDefs) {
            if ($def.Bit -ge $meaningful) { continue }
            $idx = [int][Math]::Floor($def.Bit / 8)
            $pos = 7 - ($def.Bit % 8)
            if (($body[$idx] -band [byte](1 -shl $pos)) -ne 0) { $out += $def.Name }
        }
    } catch { }
    return $out
}

function Format-KeyUsageText {
    <# 位名数组 -> 给人看的文字 (按当前语言) #>
    param([string[]]$Usages)
    $parts = @()
    foreach ($u in @($Usages)) {
        if (([string]$u) -eq '') { continue }
        $t = Get-CertText ('keyusage.' + $u)
        if ($t -eq ('keyusage.' + $u)) { $t = [string]$u }
        $parts += $t
    }
    if ($parts.Count -eq 0) { return Get-CertText 'keyusage.none' }
    return ($parts -join ', ')
}

# ------------------------------------------------------------
#  PKCS#1 <-> RSAParameters
# ------------------------------------------------------------
function ConvertFrom-Pkcs1Rsa {
    param([byte[]]$Der)
    $pos = 0
    $seq = Read-DerElement $Der ([ref]$pos)
    if ($seq.Tag -ne 0x30) { throw (Get-CertText 'err.pkcs1.structure') }
    $inner = $seq.Value
    $p = 0
    $null = Read-DerElement $inner ([ref]$p)      # version
    $mod = Read-DerElement $inner ([ref]$p)       # modulus
    $exp = Read-DerElement $inner ([ref]$p)       # publicExponent
    $d   = Read-DerElement $inner ([ref]$p)       # privateExponent
    $p1  = Read-DerElement $inner ([ref]$p)       # prime1
    $p2  = Read-DerElement $inner ([ref]$p)       # prime2
    $e1  = Read-DerElement $inner ([ref]$p)       # exponent1
    $e2  = Read-DerElement $inner ([ref]$p)       # exponent2
    $co  = Read-DerElement $inner ([ref]$p)       # coefficient

    $parms = New-Object System.Security.Cryptography.RSAParameters
    $parms.Modulus  = ConvertFrom-DerInteger $mod.Value
    $parms.Exponent = ConvertFrom-DerInteger $exp.Value
    $parms.D        = ConvertFrom-DerInteger $d.Value
    $parms.P        = ConvertFrom-DerInteger $p1.Value
    $parms.Q        = ConvertFrom-DerInteger $p2.Value
    $parms.DP       = ConvertFrom-DerInteger $e1.Value
    $parms.DQ       = ConvertFrom-DerInteger $e2.Value
    $parms.InverseQ = ConvertFrom-DerInteger $co.Value
    return $parms
}

function ConvertTo-Pkcs1Rsa {
    param([System.Security.Cryptography.RSAParameters]$P)
    $parts = @(
        (ConvertTo-DerInteger ([byte[]]@(0)))
        (ConvertTo-DerInteger $P.Modulus)
        (ConvertTo-DerInteger $P.Exponent)
        (ConvertTo-DerInteger $P.D)
        (ConvertTo-DerInteger $P.P)
        (ConvertTo-DerInteger $P.Q)
        (ConvertTo-DerInteger $P.DP)
        (ConvertTo-DerInteger $P.DQ)
        (ConvertTo-DerInteger $P.InverseQ)
    )
    return (ConvertTo-DerSequence $parts)
}

# ------------------------------------------------------------
#  PKCS#8 包装 (PrivateKeyInfo)
#  .NET Framework 4.8 没有 ExportPkcs8PrivateKey, 所以自己拼
# ------------------------------------------------------------
function ConvertTo-Pkcs8Rsa {
    param([System.Security.Cryptography.RSAParameters]$P)
    $pkcs1 = ConvertTo-Pkcs1Rsa $P
    # AlgorithmIdentifier { rsaEncryption, NULL }
    $algId = [byte[]](0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00)
    $oct = Join-Bytes @([byte[]]@(0x04), (ConvertTo-DerLength $pkcs1.Length), $pkcs1)
    $inner = Join-Bytes @([byte[]]@(0x02, 0x01, 0x00), $algId, $oct)
    return ,(Join-Bytes @([byte[]]@(0x30), (ConvertTo-DerLength $inner.Length), $inner))
}

function ConvertFrom-Pkcs8Rsa {
    param([byte[]]$Der)
    $pos = 0
    $seq = Read-DerElement $Der ([ref]$pos)
    if ($seq.Tag -ne 0x30) { throw (Get-CertText 'err.pkcs8.structure') }
    $p = 0
    $null = Read-DerElement $seq.Value ([ref]$p)   # version
    $null = Read-DerElement $seq.Value ([ref]$p)   # AlgorithmIdentifier
    $oct = Read-DerElement $seq.Value ([ref]$p)    # privateKey OCTET STRING
    if ($oct.Tag -ne 0x04) { throw (Get-CertText 'err.pkcs8.octet') }
    return (ConvertFrom-Pkcs1Rsa $oct.Value)
}

# ------------------------------------------------------------
#  PEM 读写
# ------------------------------------------------------------
function Get-PemBlocks {
    param([string]$Text)
    $blocks = @()
    if ([string]::IsNullOrEmpty($Text)) { return $blocks }
    $rx = [regex]::new('-----\s*BEGIN\s+([A-Za-z0-9 ]+?)\s*-----(.*?)-----\s*END\s+\1\s*-----', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    foreach ($m in $rx.Matches($Text)) {
        $label = $m.Groups[1].Value.Trim()
        $b64 = ($m.Groups[2].Value -replace '\s', '')
        if ($b64 -eq '') { continue }
        $blocks += [PSCustomObject]@{ Label = $label; Base64 = $b64 }
    }
    return $blocks
}

function ConvertTo-PemBlock {
    param([byte[]]$Der, [string]$Label)
    $b64 = [System.Convert]::ToBase64String($Der)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("-----BEGIN $Label-----`n")
    for ($i = 0; $i -lt $b64.Length; $i += 64) {
        [void]$sb.Append($b64.Substring($i, [System.Math]::Min(64, $b64.Length - $i)))
        [void]$sb.Append("`n")
    }
    [void]$sb.Append("-----END $Label-----`n")
    return $sb.ToString()
}

function ConvertTo-PemCertificate {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    return (ConvertTo-PemBlock $Cert.RawData 'CERTIFICATE')
}

function ConvertFrom-PemPrivateKey {
    <# 支持 PKCS#1 (RSA PRIVATE KEY) 与 PKCS#8 (PRIVATE KEY) #>
    param([string]$PemText)
    $blocks = @(Get-PemBlocks $PemText)
    if ($blocks.Count -eq 0) { throw (Get-CertText 'err.pem.no.block') }

    foreach ($b in $blocks) {
        $label = $b.Label
        if ($label -match 'ENCRYPTED') {
            throw (Get-CertText 'err.key.encrypted')
        }
        if ($label -match 'OPENSSH') {
            throw (Get-CertText 'err.key.openssh')
        }
        if ($label -match '^EC PRIVATE KEY$') {
            throw (Get-CertText 'err.key.ec')
        }
        if ($label -match '^RSA PRIVATE KEY$') {
            return (ConvertFrom-Pkcs1Rsa ([System.Convert]::FromBase64String($b.Base64)))
        }
        if ($label -match '^PRIVATE KEY$') {
            return (ConvertFrom-Pkcs8Rsa ([System.Convert]::FromBase64String($b.Base64)))
        }
    }
    throw (Get-CertText 'err.key.no.rsa')
}

function ConvertTo-PemPrivateKey {
    <# Format: Pkcs1 (默认) 或 Pkcs8 #>
    param(
        [System.Security.Cryptography.RSAParameters]$P,
        [string]$Format = 'Pkcs1'
    )
    if ($Format -eq 'Pkcs8') {
        return (ConvertTo-PemBlock (ConvertTo-Pkcs8Rsa $P) 'PRIVATE KEY')
    }
    return (ConvertTo-PemBlock (ConvertTo-Pkcs1Rsa $P) 'RSA PRIVATE KEY')
}

function Read-PrivateKeyFile {
    <# 读私钥文件: PEM 或裸 DER (PKCS#1 / PKCS#8) #>
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw (Get-CertText 'err.file.notfound' $Path) }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $text = Get-BytesAsText $bytes
    if ($text -match '-----BEGIN') {
        return (ConvertFrom-PemPrivateKey $text)
    }
    # 裸 DER: 先按 PKCS#1 试, 再按 PKCS#8
    try { return (ConvertFrom-Pkcs1Rsa $bytes) } catch { }
    try { return (ConvertFrom-Pkcs8Rsa $bytes) } catch { }
    throw (Get-CertText 'err.key.unreadable' $Path)
}

# ------------------------------------------------------------
#  密钥类型 (2.4.0): RSA / ECDSA / 后量子 (ML-DSA, SLH-DSA, 复合)
#  这一层把"要哪种密钥"与"怎么用它签 CSR"解耦, CSR 构造见 New-CsrRequest
# ------------------------------------------------------------
function Get-KeyTypeNameList {
    <# 内部使用的密钥类型名 (小写), 顺序就是界面上下拉框的顺序 #>
    return @('rsa', 'ecdsa', 'mldsa', 'slhdsa', 'composite')
}

function Resolve-KeyType {
    <# 把用户手上的若干种写法收拢成内部名; 认不出就报错, 不做猜测 #>
    param([string]$Text)
    $t = ([string]$Text).Trim().ToLowerInvariant()
    if ($t -eq '') { return 'rsa' }
    if ($t -match '^rsa[0-9]*$') { return 'rsa' }
    if ($t -match '^(ec|ecc|ecdsa)[0-9]*$') { return 'ecdsa' }
    if ($t -match '^(ml-?dsa|dilithium)[0-9]*$') { return 'mldsa' }
    if ($t -match '^(slh-?dsa|sphincsplus|sphincs)[0-9]*$') { return 'slhdsa' }
    if ($t -match '^(composite|hybrid)$') { return 'composite' }
    throw (Get-CertText 'err.keytype.unknown' $Text)
}

function Test-KeyTypeSupported {
    <# 当前运行时里有没有对应的 .NET 类型?
       RSA / ECDSA 哪个平台都有; 后量子类型要 .NET 10 以上
       (Windows PowerShell 5.1 跑在 .NET Framework 4.8 上, 一定没有)。 #>
    param([string]$KeyType)
    switch (Resolve-KeyType $KeyType) {
        'rsa'       { return [bool]('System.Security.Cryptography.RSA' -as [type]) }
        'ecdsa'     { return [bool]('System.Security.Cryptography.ECDsa' -as [type]) }
        'mldsa'     { return [bool]('System.Security.Cryptography.MLDsa' -as [type]) }
        'slhdsa'    { return [bool]('System.Security.Cryptography.SlhDsa' -as [type]) }
        'composite' { return [bool]('System.Security.Cryptography.CompositeMLDsa' -as [type]) }
    }
    return $false
}

function Get-KeyTypeDisplayName {
    param([string]$KeyType)
    switch (Resolve-KeyType $KeyType) {
        'rsa'       { return 'RSA' }
        'ecdsa'     { return 'ECDSA' }
        'mldsa'     { return 'ML-DSA' }
        'slhdsa'    { return 'SLH-DSA' }
        'composite' { return 'Composite ML-DSA' }
    }
    return [string]$KeyType
}

# ------------------------------------------------------------
#  ECDSA 曲线
# ------------------------------------------------------------
function Get-CurveNameList {
    <# 界面/命令行对外用的曲线名 #>
    return @('P256', 'P384', 'P521')
}

function ConvertTo-EcCurveName {
    <# 各种写法 -> P256 / P384 / P521 #>
    param([string]$Curve)
    $c = ([string]$Curve).Trim().ToUpperInvariant().Replace('-', '').Replace('_', '')
    if ($c -eq '') { return 'P256' }
    switch ($c) {
        'P256'       { return 'P256' }
        'P384'       { return 'P384' }
        'P521'       { return 'P521' }
        'SECP256R1'  { return 'P256' }
        'SECP384R1'  { return 'P384' }
        'SECP521R1'  { return 'P521' }
        'PRIME256V1' { return 'P256' }
        'NISTP256'   { return 'P256' }
        'NISTP384'   { return 'P384' }
        'NISTP521'   { return 'P521' }
        '256'        { return 'P256' }
        '384'        { return 'P384' }
        '521'        { return 'P521' }
    }
    throw (Get-CertText 'err.curve.unknown' $Curve)
}

function ConvertTo-EcCurve {
    param([string]$Curve)
    switch (ConvertTo-EcCurveName $Curve) {
        'P256' { return [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256 }
        'P384' { return [System.Security.Cryptography.ECCurve+NamedCurves]::nistP384 }
        'P521' { return [System.Security.Cryptography.ECCurve+NamedCurves]::nistP521 }
    }
}

function ConvertFrom-EcCurveToOid {
    <# 命名曲线 OID。
       注意: .NET Framework 上 ExportParameters().Curve.Oid 是空的, 只能自己映射 #>
    param([string]$Curve)
    switch (ConvertTo-EcCurveName $Curve) {
        'P256' { return '1.2.840.10045.3.1.7' }
        'P384' { return '1.3.132.0.34' }
        'P521' { return '1.3.132.0.35' }
    }
}

function ConvertFrom-EcOidToCurve {
    param([string]$Oid)
    switch ([string]$Oid) {
        '1.2.840.10045.3.1.7' { return 'P256' }
        '1.3.132.0.34'        { return 'P384' }
        '1.3.132.0.35'        { return 'P521' }
    }
    return ''
}

# ------------------------------------------------------------
#  后量子算法表
#  Member 是 .NET 里的静态属性名; 用反射取值, 免得旧运行时解析不到类型
# ------------------------------------------------------------
function Get-PqcAlgorithmList {
    param([string]$KeyType)
    switch (Resolve-KeyType $KeyType) {
        'mldsa' {
            return @(
                [PSCustomObject]@{ Name = 'ML-DSA-44'; Member = 'MLDsa44'; Label = 'ML-DSA-44' }
                [PSCustomObject]@{ Name = 'ML-DSA-65'; Member = 'MLDsa65'; Label = 'ML-DSA-65' }
                [PSCustomObject]@{ Name = 'ML-DSA-87'; Member = 'MLDsa87'; Label = 'ML-DSA-87' }
            )
        }
        'slhdsa' {
            return @(
                [PSCustomObject]@{ Name = 'SLH-DSA-SHA2-128s';  Member = 'SlhDsaSha2_128s';  Label = 'SLH-DSA-SHA2-128s' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHA2-128f';  Member = 'SlhDsaSha2_128f';  Label = 'SLH-DSA-SHA2-128f' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHAKE-128s'; Member = 'SlhDsaShake128s';  Label = 'SLH-DSA-SHAKE-128s' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHAKE-128f'; Member = 'SlhDsaShake128f';  Label = 'SLH-DSA-SHAKE-128f' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHA2-192s';  Member = 'SlhDsaSha2_192s';  Label = 'SLH-DSA-SHA2-192s' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHA2-192f';  Member = 'SlhDsaSha2_192f';  Label = 'SLH-DSA-SHA2-192f' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHAKE-192s'; Member = 'SlhDsaShake192s';  Label = 'SLH-DSA-SHAKE-192s' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHAKE-192f'; Member = 'SlhDsaShake192f';  Label = 'SLH-DSA-SHAKE-192f' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHA2-256s';  Member = 'SlhDsaSha2_256s';  Label = 'SLH-DSA-SHA2-256s' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHA2-256f';  Member = 'SlhDsaSha2_256f';  Label = 'SLH-DSA-SHA2-256f' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHAKE-256s'; Member = 'SlhDsaShake256s';  Label = 'SLH-DSA-SHAKE-256s' }
                [PSCustomObject]@{ Name = 'SLH-DSA-SHAKE-256f'; Member = 'SlhDsaShake256f';  Label = 'SLH-DSA-SHAKE-256f' }
            )
        }
        'composite' {
            return @(
                [PSCustomObject]@{ Name = 'ML-DSA-44+ECDSA-P256'; Member = 'MLDsa44WithECDsaP256'; Label = 'ML-DSA-44 + ECDSA P-256' }
                [PSCustomObject]@{ Name = 'ML-DSA-44+RSA-2048';   Member = 'MLDsa44WithRSA2048Pss'; Label = 'ML-DSA-44 + RSA-2048 (PSS)' }
                [PSCustomObject]@{ Name = 'ML-DSA-65+ECDSA-P384'; Member = 'MLDsa65WithECDsaP384'; Label = 'ML-DSA-65 + ECDSA P-384' }
                [PSCustomObject]@{ Name = 'ML-DSA-65+RSA-3072';   Member = 'MLDsa65WithRSA3072Pss'; Label = 'ML-DSA-65 + RSA-3072 (PSS)' }
                [PSCustomObject]@{ Name = 'ML-DSA-87+ECDSA-P521'; Member = 'MLDsa87WithECDsaP521'; Label = 'ML-DSA-87 + ECDSA P-521' }
                [PSCustomObject]@{ Name = 'ML-DSA-87+RSA-4096';   Member = 'MLDsa87WithRSA4096Pss'; Label = 'ML-DSA-87 + RSA-4096 (PSS)' }
            )
        }
    }
    return @()
}

function Resolve-PqcAlgorithm {
    <# 算法名容错: 大小写、空格、连字符都不敏感; 认不出时把可选项列出来 #>
    param([string]$KeyType, [string]$Text)
    $list = @(Get-PqcAlgorithmList $KeyType)
    if ($list.Count -eq 0) { throw (Get-CertText 'err.pqc.notpqc' (Get-KeyTypeDisplayName $KeyType)) }
    $want = ([string]$Text).Trim()
    if ($want -eq '') { return $list[0] }
    foreach ($a in $list) { if ($a.Name -eq $want) { return $a } }
    $wr = $want.ToUpperInvariant() -replace '[^A-Z0-9]', ''
    foreach ($a in $list) {
        if (($a.Name.ToUpperInvariant() -replace '[^A-Z0-9]', '') -eq $wr) { return $a }
    }
    throw (Get-CertText 'err.pqc.unknown' $Text (($list | ForEach-Object { $_.Name }) -join ', '))
}

# ------------------------------------------------------------
#  生成密钥对象
# ------------------------------------------------------------
function New-CsrKey {
    <# 返回 @{ KeyType; Key; Label; KeySize; Curve; PqcAlgorithm }
       Key 是 RSA / ECDsa / MLDsa / SlhDsa / CompositeMLDsa 实例。
       后量子类型在旧运行时里不存在 —— 这里直接给明确提示, 不让上层去猜。 #>
    param(
        [string]$KeyType = 'rsa',
        [int]$KeySize = 2048,
        [string]$Curve = 'P256',
        [string]$PqcAlgorithm = ''
    )
    $kt = Resolve-KeyType $KeyType
    if (-not (Test-KeyTypeSupported $kt)) {
        throw (Get-CertText 'err.keytype.unsupported' (Get-KeyTypeDisplayName $kt) (Get-PlatformLabel))
    }

    switch ($kt) {
        'rsa' {
            if ($KeySize -lt 1024 -or $KeySize -gt 8192) {
                throw (Get-CertText 'cli.param.invalid' '-KeySize' $KeySize)
            }
            $key = [System.Security.Cryptography.RSA]::Create($KeySize)
            return [PSCustomObject]@{
                KeyType = 'rsa'; Key = $key; KeySize = $KeySize
                Label = ('RSA ' + $KeySize + '-bit'); Curve = ''; PqcAlgorithm = ''
            }
        }
        'ecdsa' {
            $curveName = ConvertTo-EcCurveName $Curve
            $key = [System.Security.Cryptography.ECDsa]::Create((ConvertTo-EcCurve $curveName))
            return [PSCustomObject]@{
                KeyType = 'ecdsa'; Key = $key; KeySize = $key.KeySize
                Label = ('ECDSA P-' + ($curveName -replace '^P', '')); Curve = $curveName; PqcAlgorithm = ''
            }
        }
        'mldsa' {
            $alg = Resolve-PqcAlgorithm 'mldsa' $PqcAlgorithm
            $algType = 'System.Security.Cryptography.MLDsaAlgorithm' -as [type]
            $value = $algType.GetProperty($alg.Member).GetValue($null)
            $key = [System.Security.Cryptography.MLDsa]::GenerateKey($value)
            return [PSCustomObject]@{
                KeyType = 'mldsa'; Key = $key; KeySize = 0
                Label = $alg.Label; Curve = ''; PqcAlgorithm = $alg.Name
            }
        }
        'slhdsa' {
            $alg = Resolve-PqcAlgorithm 'slhdsa' $PqcAlgorithm
            $algType = 'System.Security.Cryptography.SlhDsaAlgorithm' -as [type]
            $value = $algType.GetProperty($alg.Member).GetValue($null)
            try {
                $key = [System.Security.Cryptography.SlhDsa]::GenerateKey($value)
            } catch {
                # 有类型不代表平台支持: 底层 OpenSSL 没带 SLH-DSA 时这里会炸
                throw (Get-CertText 'err.pqc.platform' $alg.Name ($_.Exception.Message -replace '\s+', ' '))
            }
            return [PSCustomObject]@{
                KeyType = 'slhdsa'; Key = $key; KeySize = 0
                Label = $alg.Label; Curve = ''; PqcAlgorithm = $alg.Name
            }
        }
        'composite' {
            $alg = Resolve-PqcAlgorithm 'composite' $PqcAlgorithm
            $algType = 'System.Security.Cryptography.CompositeMLDsaAlgorithm' -as [type]
            $value = $algType.GetProperty($alg.Member).GetValue($null)
            try {
                $key = [System.Security.Cryptography.CompositeMLDsa]::GenerateKey($value)
            } catch {
                throw (Get-CertText 'err.pqc.platform' $alg.Name ($_.Exception.Message -replace '\s+', ' '))
            }
            return [PSCustomObject]@{
                KeyType = 'composite'; Key = $key; KeySize = 0
                Label = $alg.Label; Curve = ''; PqcAlgorithm = $alg.Name
            }
        }
    }
    throw (Get-CertText 'err.keytype.unknown' $KeyType)
}

function Get-CsrKeyDescription {
    param($KeyInfo)
    if (-not $KeyInfo) { return '' }
    return [string]$KeyInfo.Label
}

# ------------------------------------------------------------
#  ECDSA 私钥的 DER 编码
#  .NET Framework 4.8 的 ECDsa 没有 ExportPkcs8PrivateKey, 自己拼 SEC1 / PKCS#8
# ------------------------------------------------------------
function ConvertTo-EcPrivateKeySec1 {
    <# RFC 5915:
       ECPrivateKey ::= SEQUENCE {
         version INTEGER 1,
         privateKey OCTET STRING,
         parameters [0] EXPLICIT ECParameters OPTIONAL,   -- 命名曲线 OID
         publicKey  [1] EXPLICIT BIT STRING OPTIONAL } #>
    param($KeyInfo)
    $p = $KeyInfo.Key.ExportParameters($true)
    $curveOid = ConvertFrom-EcCurveToOid $KeyInfo.Curve
    if ($curveOid -eq '') { throw (Get-CertText 'err.curve.unknown' $KeyInfo.Curve) }

    $body = @(
        (ConvertTo-DerInteger ([byte[]]@(1)))
        (Join-Bytes @([byte[]]@(0x04), (ConvertTo-DerLength $p.D.Length), $p.D))
    )
    $oidDer = ConvertTo-DerOid $curveOid
    $body += (Join-Bytes @([byte[]]@(0xA0), (ConvertTo-DerLength $oidDer.Length), $oidDer))

    $point = Join-Bytes @([byte[]]@(0x04), $p.Q.X, $p.Q.Y)
    $bit = Join-Bytes @([byte[]]@(0x03), (ConvertTo-DerLength ($point.Length + 1)), ([byte[]]@(0x00)), $point)
    $body += (Join-Bytes @([byte[]]@(0xA1), (ConvertTo-DerLength $bit.Length), $bit))

    return (ConvertTo-DerSequence $body)
}

function ConvertTo-EcPkcs8 {
    <# PKCS#8 PrivateKeyInfo, 里面装 SEC1 的 ECPrivateKey #>
    param($KeyInfo)
    $sec1 = ConvertTo-EcPrivateKeySec1 $KeyInfo
    $curveOid = ConvertFrom-EcCurveToOid $KeyInfo.Curve
    $algId = ConvertTo-DerSequence @(
        (ConvertTo-DerOid '1.2.840.10045.2.1')
        (ConvertTo-DerOid $curveOid)
    )
    $oct = Join-Bytes @([byte[]]@(0x04), (ConvertTo-DerLength $sec1.Length), $sec1)
    $inner = Join-Bytes @((ConvertTo-DerInteger ([byte[]]@(0))), $algId, $oct)
    return (Join-Bytes @([byte[]]@(0x30), (ConvertTo-DerLength $inner.Length), $inner))
}

function ConvertFrom-EcPrivateKeySec1 {
    <# SEC1 DER -> ECDsa 实例 (读回 .key 文件时用)。
       注意: 放进 PKCS#8 时, .NET 常把曲线的 [0] parameters 省掉 (外层 algId 里已有),
       这时靠 -Curve 传进来, 不然会误判成"不认识的曲线"。 #>
    param([byte[]]$Der, [string]$Curve = '')
    $pos = 0
    $seq = Read-DerElement $Der ([ref]$pos)
    if ($seq.Tag -ne 0x30) { throw (Get-CertText 'err.key.unreadable' '') }
    $p = 0
    $null = Read-DerElement $seq.Value ([ref]$p)          # version
    $priv = Read-DerElement $seq.Value ([ref]$p)          # privateKey
    $curveName = ''
    $x = $null; $y = $null
    while ($p -lt $seq.Value.Length) {
        $el = Read-DerElement $seq.Value ([ref]$p)
        if ($el.Tag -eq 0xA0) {
            $q = 0
            $oidEl = Read-DerElement $el.Value ([ref]$q)
            if ($oidEl.Tag -eq 0x06) { $curveName = ConvertFrom-EcOidToCurve (ConvertDerOidText $oidEl.Value) }
        } elseif ($el.Tag -eq 0xA1) {
            $q = 0
            $bitEl = Read-DerElement $el.Value ([ref]$q)
            if ($bitEl.Tag -eq 0x03 -and $bitEl.Value.Length -gt 1) {
                $point = New-Object byte[] ($bitEl.Value.Length - 1)
                [System.Array]::Copy($bitEl.Value, 1, $point, 0, $point.Length)
                if ($point.Length -ge 3 -and $point[0] -eq 0x04) {
                    $half = [int](($point.Length - 1) / 2)
                    $x = New-Object byte[] $half
                    $y = New-Object byte[] $half
                    [System.Array]::Copy($point, 1, $x, 0, $half)
                    [System.Array]::Copy($point, (1 + $half), $y, 0, $half)
                }
            }
        }
    }
    if ($curveName -eq '') { $curveName = ([string]$Curve).Trim() }
    if ($curveName -eq '') { throw (Get-CertText 'err.curve.unknown' '') }

    $parms = New-Object System.Security.Cryptography.ECParameters
    $parms.Curve = ConvertTo-EcCurve $curveName
    $parms.D = $priv.Value
    if ($x -and $y) {
        $point = New-Object System.Security.Cryptography.ECPoint
        $point.X = $x
        $point.Y = $y
        $parms.Q = $point
    }
    $ec = [System.Security.Cryptography.ECDsa]::Create()
    $ec.ImportParameters($parms)
    return $ec
}

function Export-CsrKeyText {
    <# 私钥 -> PEM。Format 为空时按类型选最通用的那种:
       RSA -> PKCS#1 (RSA PRIVATE KEY)
       ECDSA -> PKCS#8 (PRIVATE KEY), sec1 时给 EC PRIVATE KEY
       后量子 -> PKCS#8 (PRIVATE KEY) #>
    param($KeyInfo, [string]$Format = '')
    if (-not $KeyInfo) { throw (Get-CertText 'err.key.unreadable' '') }
    $fmt = ([string]$Format).Trim().ToLowerInvariant()

    switch ($KeyInfo.KeyType) {
        'rsa' {
            $parms = $KeyInfo.Key.ExportParameters($true)
            if ($fmt -eq 'pkcs8') { return (ConvertTo-PemBlock (ConvertTo-Pkcs8Rsa $parms) 'PRIVATE KEY') }
            return (ConvertTo-PemBlock (ConvertTo-Pkcs1Rsa $parms) 'RSA PRIVATE KEY')
        }
        'ecdsa' {
            if ($fmt -eq 'sec1') { return (ConvertTo-PemBlock (ConvertTo-EcPrivateKeySec1 $KeyInfo) 'EC PRIVATE KEY') }
            if ($fmt -eq 'pkcs1') { throw (Get-CertText 'err.keyformat.mismatch' 'ECDSA' 'PKCS#1') }
            $pkcs8 = $null
            try { $pkcs8 = $KeyInfo.Key.ExportPkcs8PrivateKey() } catch { }
            if (-not $pkcs8) { $pkcs8 = ConvertTo-EcPkcs8 $KeyInfo }
            return (ConvertTo-PemBlock $pkcs8 'PRIVATE KEY')
        }
        default {
            $der = $KeyInfo.Key.ExportPkcs8PrivateKey()
            return (ConvertTo-PemBlock $der 'PRIVATE KEY')
        }
    }
}

# ------------------------------------------------------------
#  从证书读密钥类型 (续期要沿用旧证书的算法)
# ------------------------------------------------------------
function Get-CertKeyInfo {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    $info = [PSCustomObject]@{
        KeyType = 'unknown'; Curve = ''; PqcAlgorithm = ''; KeySize = 0; Label = ''
    }
    if (-not $Cert) { return $info }

    $oid = ''
    try { $oid = [string]$Cert.PublicKey.Oid.Value } catch { }

    switch ($oid) {
        '1.2.840.113549.1.1.1' {
            $info.KeyType = 'rsa'
            $parms = Get-RsaPublicParameters $Cert
            if ($parms -and $parms.Modulus) { $info.KeySize = $parms.Modulus.Length * 8 }
            $info.Label = 'RSA ' + $info.KeySize + '-bit'
            return $info
        }
        '1.2.840.10045.2.1' {
            $info.KeyType = 'ecdsa'
            $curveOid = ''
            try {
                # PublicKey.EncodedParameters 就是 id-ecPublicKey 的参数: 命名曲线 OID
                $raw = $Cert.PublicKey.EncodedParameters.RawData
                if ($raw -and $raw.Length -gt 0) {
                    $p = 0
                    $el = Read-DerElement $raw ([ref]$p)
                    if ($el.Tag -eq 0x06) { $curveOid = ConvertDerOidText $el.Value }
                }
            } catch { }
            $curve = ConvertFrom-EcOidToCurve $curveOid
            $info.Curve = $curve
            if ($curve -ne '') {
                $info.KeySize = [int]($curve -replace '^P', '')
                $info.Label = 'ECDSA P-' + ($curve -replace '^P', '')
            } else {
                $info.Label = 'ECDSA'
            }
            return $info
        }
    }

    $pq = @{
        '2.16.840.1.101.3.4.3.17' = 'ML-DSA-44'
        '2.16.840.1.101.3.4.3.18' = 'ML-DSA-65'
        '2.16.840.1.101.3.4.3.19' = 'ML-DSA-87'
    }
    if ($pq.ContainsKey($oid)) {
        $info.KeyType = 'mldsa'
        $info.PqcAlgorithm = $pq[$oid]
        $info.Label = $pq[$oid]
        return $info
    }
    if ($oid -ne '') { $info.Label = $oid }
    return $info
}

function ConvertFrom-Pkcs8EcPrivateKey {
    <# PKCS#8 里装 EC 私钥: PrivateKeyInfo{ version, algId{ id-ecPublicKey, curveOid }, OCTET STRING(ECPrivateKey) } #>
    param([byte[]]$Der)
    $pos = 0
    $seq = Read-DerElement $Der ([ref]$pos)
    if ($seq.Tag -ne 0x30) { throw (Get-CertText 'err.key.unreadable' '') }
    $p = 0
    $null = Read-DerElement $seq.Value ([ref]$p)             # version
    $algId = Read-DerElement $seq.Value ([ref]$p)
    $q = 0
    $oidDoc = Read-DerElement $algId.Value ([ref]$q)
    $curveEl = Read-DerElement $algId.Value ([ref]$q)
    if ($oidDoc.Tag -ne 0x06 -or $curveEl.Tag -ne 0x06) { throw (Get-CertText 'err.key.unreadable' '') }
    $curveOid = ConvertDerOidText $curveEl.Value
    $curve = ConvertFrom-EcOidToCurve $curveOid
    if ($curve -eq '') { throw (Get-CertText 'err.curve.unknown' $curveOid) }
    $oct = Read-DerElement $seq.Value ([ref]$p)
    $ec = ConvertFrom-EcPrivateKeySec1 $oct.Value $curve
    return [PSCustomObject]@{
        KeyType = 'ecdsa'; Key = $ec; KeySize = [int]($curve -replace '^P', '')
        Label = ('ECDSA P-' + ($curve -replace '^P', '')); Curve = $curve; PqcAlgorithm = ''
    }
}

function ConvertFrom-PemPrivateKeyAny {
    <# PEM -> 密钥对象 (KeyInfo): RSA (PKCS#1 / PKCS#8) 与 ECDSA (SEC1 / PKCS#8) #>
    param([string]$PemText)
    $blocks = @(Get-PemBlocks $PemText)
    if ($blocks.Count -eq 0) { throw (Get-CertText 'err.pem.no.block') }

    foreach ($b in $blocks) {
        $label = $b.Label
        if ($label -match 'ENCRYPTED') { throw (Get-CertText 'err.key.encrypted') }
        if ($label -match 'OPENSSH') { throw (Get-CertText 'err.key.openssh') }
        $der = [System.Convert]::FromBase64String($b.Base64)
        if ($label -match '^RSA PRIVATE KEY$') {
            $parms = ConvertFrom-Pkcs1Rsa $der
            $rsa = [System.Security.Cryptography.RSA]::Create()
            $rsa.ImportParameters($parms)
            return [PSCustomObject]@{
                KeyType = 'rsa'; Key = $rsa; KeySize = $rsa.KeySize
                Label = ('RSA ' + $rsa.KeySize + '-bit'); Curve = ''; PqcAlgorithm = ''
            }
        }
        if ($label -match '^EC PRIVATE KEY$') {
            $ec = ConvertFrom-EcPrivateKeySec1 $der
            $curve = ''
            try { $curve = ConvertFrom-EcOidToCurve $ec.ExportParameters($false).Curve.Oid.Value } catch { }
            if ($curve -eq '') {
                switch ($ec.KeySize) {
                    256 { $curve = 'P256' }
                    384 { $curve = 'P384' }
                    521 { $curve = 'P521' }
                }
            }
            return [PSCustomObject]@{
                KeyType = 'ecdsa'; Key = $ec; KeySize = $ec.KeySize
                Label = ('ECDSA ' + $ec.KeySize + '-bit'); Curve = $curve; PqcAlgorithm = ''
            }
        }
        if ($label -match '^PRIVATE KEY$') {
            # PKCS#8: 先看 algId 的第一个 OID 决定是什么密钥
            $algOid = ''
            try {
                $p0 = 0
                $outer = Read-DerElement $der ([ref]$p0)
                $p1 = 0
                $null = Read-DerElement $outer.Value ([ref]$p1)
                $algId = Read-DerElement $outer.Value ([ref]$p1)
                $p2 = 0
                $oidEl = Read-DerElement $algId.Value ([ref]$p2)
                if ($oidEl.Tag -eq 0x06) { $algOid = ConvertDerOidText $oidEl.Value }
            } catch { }
            switch ($algOid) {
                '1.2.840.10045.2.1' { return (ConvertFrom-Pkcs8EcPrivateKey $der) }
                '1.2.840.113549.1.1.1' {
                    $parms = ConvertFrom-Pkcs8Rsa $der
                    $rsa = [System.Security.Cryptography.RSA]::Create()
                    $rsa.ImportParameters($parms)
                    return [PSCustomObject]@{
                        KeyType = 'rsa'; Key = $rsa; KeySize = $rsa.KeySize
                        Label = ('RSA ' + $rsa.KeySize + '-bit'); Curve = ''; PqcAlgorithm = ''
                    }
                }
                '2.16.840.1.101.3.4.3.17' { return (ConvertFrom-Pkcs8Pqc $der 'ML-DSA-44' 'MLDsa') }
                '2.16.840.1.101.3.4.3.18' { return (ConvertFrom-Pkcs8Pqc $der 'ML-DSA-65' 'MLDsa') }
                '2.16.840.1.101.3.4.3.19' { return (ConvertFrom-Pkcs8Pqc $der 'ML-DSA-87' 'MLDsa') }
            }
            throw (Get-CertText 'err.key.unreadable' $algOid)
        }
    }
    throw (Get-CertText 'err.key.unreadable' '')
}

function ConvertFrom-Pkcs8Pqc {
    <# 后量子 PKCS#8 交给运行时自己读 (只有带这些类型的运行时才可能走到这里) #>
    param([byte[]]$Der, [string]$Label, [string]$TypeName)
    $t = ('System.Security.Cryptography.' + $TypeName) -as [type]
    if (-not $t) { throw (Get-CertText 'err.keytype.unsupported' $Label (Get-PlatformLabel)) }
    $pem = ConvertTo-PemBlock $Der 'PRIVATE KEY'
    try { $key = $t::ImportFromPem($pem) } catch { throw (Get-CertText 'err.pqc.platform' $Label ($_.Exception.Message -replace '\s+', ' ')) }
    return [PSCustomObject]@{
        KeyType = 'mldsa'; Key = $key; KeySize = 0
        Label = $Label; Curve = ''; PqcAlgorithm = $Label
    }
}

function Read-PrivateKeyAnyFile {
    <# 读私钥文件 (任意类型): PEM 或裸 DER #>
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw (Get-CertText 'err.file.notfound' $Path) }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $text = Get-BytesAsText $bytes
    if ($text -match '-----BEGIN') { return (ConvertFrom-PemPrivateKeyAny $text) }
    try { return (ConvertFrom-PemPrivateKeyAny (ConvertTo-PemBlock $bytes 'PRIVATE KEY')) } catch { }
    try {
        $parms = ConvertFrom-Pkcs1Rsa $bytes
        $rsa = [System.Security.Cryptography.RSA]::Create()
        $rsa.ImportParameters($parms)
        return [PSCustomObject]@{
            KeyType = 'rsa'; Key = $rsa; KeySize = $rsa.KeySize
            Label = ('RSA ' + $rsa.KeySize + '-bit'); Curve = ''; PqcAlgorithm = ''
        }
    } catch { }
    throw (Get-CertText 'err.key.unreadable' $Path)
}

function New-RsaKeyPair {
    param([int]$KeySize = 2048)
    $rsa = [System.Security.Cryptography.RSA]::Create($KeySize)
    try {
        $parms = $rsa.ExportParameters($true)
    } finally { $rsa.Dispose() }
    return $parms
}

# ------------------------------------------------------------
#  哈希算法
# ------------------------------------------------------------
function ConvertTo-HashAlgorithmName {
    param([string]$Name)
    $n = ([string]$Name).ToUpperInvariant().Replace('-', '')
    switch ($n) {
        'SHA1'   { return [System.Security.Cryptography.HashAlgorithmName]::SHA1 }
        'SHA256' { return [System.Security.Cryptography.HashAlgorithmName]::SHA256 }
        'SHA384' { return [System.Security.Cryptography.HashAlgorithmName]::SHA384 }
        'SHA512' { return [System.Security.Cryptography.HashAlgorithmName]::SHA512 }
        default  { throw (Get-CertText 'err.hash.unsupported' $Name) }
    }
}

# ------------------------------------------------------------
#  CSR (PKCS#10) —— 纯 .NET 生成, 跨平台
# ------------------------------------------------------------
function Test-CsrBackendAvailable {
    return [bool]('System.Security.Cryptography.X509Certificates.CertificateRequest' -as [type])
}

# certreq 只存在于 Windows, 而 lib/CertWindows.ps1 也只在 Windows 上加载。
# 所以在跨平台代码里直接写 Test-CertReqAvailable 是错的 —— Linux 上会报
# "The term 'Test-CertReqAvailable' is not recognized"(2.3.1 的 CI 就栽在这里)。
# 想知道能不能用 certreq, 一律走这个函数。
function Test-CertReqUsable {
    if (-not (Get-Command Test-CertReqAvailable -ErrorAction SilentlyContinue)) { return $false }
    try { return [bool](Test-CertReqAvailable) } catch { return $false }
}

function New-CsrRequest {
    <# 生成 PKCS#10 CSR。
       密钥来源二选一:
         -KeyInfo (New-CsrKey 的返回值): 支持 RSA / ECDSA / ML-DSA / SLH-DSA / CompositeMLDsa
         -Rsa (旧参数): 直接给一个 RSA 实例, 2.0~2.3 的调用方还在用
       注意: 后量子 / ECDSA 的签名算法由密钥自身决定, HashAlgorithm 只对 RSA 有效 #>
    param(
        [hashtable]$Fields,
        [string[]]$EkuOids = @(),
        [string[]]$SanEntries = @(),
        [string[]]$KeyUsage = @(),
        [int]$KeySize = 2048,
        [string]$HashAlgorithm = 'SHA256',
        [string]$Curve = 'P256',
        [string]$PqcAlgorithm = '',
        $Rsa = $null,
        $KeyInfo = $null
    )
    if (-not (Test-CsrBackendAvailable)) { throw (Get-CertText 'err.no.certificaterequest') }

    $ownKey = $false
    if (-not $KeyInfo) {
        if ($Rsa) {
            # 旧调用方传进来的 RSA: 包成 KeyInfo, 所有权仍在调用方
            $size = 0
            try { $size = $Rsa.KeySize } catch { }
            $KeyInfo = [PSCustomObject]@{
                KeyType = 'rsa'; Key = $Rsa; KeySize = $size
                Label = ('RSA ' + $size + '-bit'); Curve = ''; PqcAlgorithm = ''
            }
        } else {
            $KeyInfo = New-CsrKey -KeyType 'rsa' -KeySize $KeySize
            $ownKey = $true
        }
    }

    try {
        $dnDer = New-DistinguishedNameDer $Fields
        $dn = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new([byte[]]$dnDer)
        $hash = ConvertTo-HashAlgorithmName $HashAlgorithm

        switch ($KeyInfo.KeyType) {
            'rsa' {
                $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                    $dn, $KeyInfo.Key, $hash, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            }
            'ecdsa' {
                $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                    $dn, $KeyInfo.Key, $hash)
            }
            default {
                # 后量子签名不在外部指定哈希 (算法内部固定), 构造器只有 (DN, key)。
                # 有类型不代表平台能造 CSR —— 底层 OpenSSL 没实现时会抛
                # "Operation is not supported on this platform", 这里翻译成人话。
                try {
                    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                        $dn, $KeyInfo.Key)
                } catch {
                    if ($_.Exception.Message -match 'not supported') {
                        throw (Get-CertText 'err.pqc.csr' $KeyInfo.Label ($_.Exception.Message -replace '\s+', ' '))
                    }
                    throw
                }
            }
        }

        $san = New-SanExtensionDer $SanEntries
        if ($san) {
            [void]$req.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.17', [byte[]]$san, $false))
        }
        $eku = New-EkuExtensionDer $EkuOids
        if ($eku) {
            [void]$req.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.37', [byte[]]$eku, $false))
        }
        $ku = New-KeyUsageExtensionDer $KeyUsage
        if ($ku) {
            # RFC 5280: 证书里带 KeyUsage 时 SHOULD 标 critical, 否则 CA/校验方容易忽视它
            [void]$req.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.15', [byte[]]$ku, $true))
        }

        $der = $req.CreateSigningRequest()
        return [PSCustomObject]@{
            Der           = $der
            Pem           = (ConvertTo-PemBlock $der 'CERTIFICATE REQUEST')
            Rsa           = $(if ($KeyInfo.KeyType -eq 'rsa') { $KeyInfo.Key } else { $null })
            Key           = $KeyInfo.Key
            KeyInfo       = $KeyInfo
            KeyType       = $KeyInfo.KeyType
            KeyLabel      = $KeyInfo.Label
            Curve         = $KeyInfo.Curve
            PqcAlgorithm  = $KeyInfo.PqcAlgorithm
            HashAlgorithm = $HashAlgorithm
            OwnsKey       = $ownKey
            Extensions    = $req.CertificateExtensions.Count
        }
    } catch {
        if ($ownKey -and $KeyInfo -and $KeyInfo.Key) { try { $KeyInfo.Key.Dispose() } catch { } }
        throw
    }
}

function Get-CsrSummaryText {
    <# 粗略解析 CSR 的 DN 与扩展 OID, 用于日志核对 #>
    param([byte[]]$Der)
    $lines = @()
    try {
        $pos = 0
        $outer = Read-DerElement $Der ([ref]$pos)
        if ($outer.Tag -ne 0x30) { throw (Get-CertText 'csr.unparsed') }

        $p = 0
        $ci = Read-DerElement $outer.Value ([ref]$p)         # CertificationRequestInfo
        if ($ci.Tag -ne 0x30) { throw (Get-CertText 'csr.unparsed') }

        $q = 0
        $null = Read-DerElement $ci.Value ([ref]$q)          # version
        $subject = Read-DerElement $ci.Value ([ref]$q)       # subject (Name)
        $lines += ((Get-CertText 'csr.subject') + ': ' + (ConvertFrom-DnDer (Get-DerElementRaw $subject)))

        $null = Read-DerElement $ci.Value ([ref]$q)          # subjectPKInfo
        if ($q -lt $ci.Value.Length) {
            $attrs = Read-DerElement $ci.Value ([ref]$q)     # attributes [0] IMPLICIT SET
            if ($attrs.Tag -eq 0xA0) {
                foreach ($oidText in (Get-CsrExtensionOids $attrs.Value)) {
                    $lines += ('  ' + (Get-CertText 'csr.extension') + ': ' + $oidText)
                }
            }
        }
    } catch {
        $lines += (Get-CertText 'csr.unparsed')
    }
    return ($lines -join "`n")
}

function Get-DerElementRaw {
    <# 把 Read-DerElement 的结果还原成完整 TLV (tag + length + value) #>
    param($Element)
    return ,(Join-Bytes @([byte[]]@($Element.Tag), (ConvertTo-DerLength $Element.Length), $Element.Value))
}

function Get-CsrExtensionOids {
    <# 从 CertificationRequestInfo 的 attributes 里取出 extensionRequest 的扩展 OID 列表。
       结构: [0] SET OF Attribute
             Attribute   = SEQUENCE { type OID, values SET OF ANY }
             values      = SET { SEQUENCE OF Extension }
             Extension   = SEQUENCE { extnID OID, [critical], extnValue OCTET STRING } #>
    param([byte[]]$AttributesContent)
    $oids = @()
    if ($null -eq $AttributesContent -or $AttributesContent.Length -eq 0) { return $oids }

    $r = 0
    while ($r -lt $AttributesContent.Length) {
        $attr = Read-DerElement $AttributesContent ([ref]$r)
        if ($attr.Tag -ne 0x30) { continue }

        $a = 0
        $typeOid = Read-DerElement $attr.Value ([ref]$a)
        if ($typeOid.Tag -ne 0x06) { continue }
        if ((ConvertDerOidText $typeOid.Value) -ne '1.2.840.113549.1.9.14') { continue }

        $vals = Read-DerElement $attr.Value ([ref]$a)
        if ($vals.Tag -ne 0x31) { continue }

        $s = 0
        $extensions = Read-DerElement $vals.Value ([ref]$s)
        if ($extensions.Tag -ne 0x30) { continue }

        $e = 0
        while ($e -lt $extensions.Value.Length) {
            $ext = Read-DerElement $extensions.Value ([ref]$e)
            if ($ext.Tag -ne 0x30) { continue }
            $x = 0
            $extOid = Read-DerElement $ext.Value ([ref]$x)
            if ($extOid.Tag -eq 0x06) { $oids += (ConvertDerOidText $extOid.Value) }
        }
    }
    return $oids
}

function ConvertFrom-DnDerFields {
    <# 把 DN 的 DER 解成有序的 @{ Key = 'CN'; Value = '...' } 列表 (续期回填要用字段而不是拼好的字符串)。
       同时接受两种输入: 完整的 RDNSequence (0x30 ...) 或它的内容 (直接以 RDN 的 0x31 开头)。 #>
    param([byte[]]$Der)
    $list = @()
    if ($null -eq $Der -or $Der.Length -eq 0) { return $list }
    try {
        $content = $Der
        if ($Der[0] -eq 0x30) {
            $pos = 0
            $seq = Read-DerElement $Der ([ref]$pos)
            $content = $seq.Value
        }
        $p = 0
        while ($p -lt $content.Length) {
            $set = Read-DerElement $content ([ref]$p)
            if ($set.Tag -ne 0x31) { break }
            $s = 0
            while ($s -lt $set.Value.Length) {
                $atv = Read-DerElement $set.Value ([ref]$s)
                $a = 0
                $oid = Read-DerElement $atv.Value ([ref]$a)
                $val = Read-DerElement $atv.Value ([ref]$a)
                $list += [PSCustomObject]@{
                    Key   = (Get-DnAttributeKey (ConvertDerOidText $oid.Value))
                    Value = (Get-BytesAsText $val.Value)
                }
            }
        }
    } catch { }
    return $list
}

function ConvertFrom-DnDer {
    <# 把 DN 的 DER 解成 "CN=..., O=..." 便于显示 #>
    param([byte[]]$Der)
    $parts = @()
    foreach ($f in @(ConvertFrom-DnDerFields $Der)) {
        $parts += ($f.Key + '=' + $f.Value)
    }
    return ($parts -join ', ')
}

function Get-DnAttributeKey {
    param([string]$Oid)
    switch ($Oid) {
        '2.5.4.6'               { return 'C' }
        '2.5.4.8'               { return 'S' }
        '2.5.4.7'               { return 'L' }
        '2.5.4.10'              { return 'O' }
        '2.5.4.11'              { return 'OU' }
        '2.5.4.3'               { return 'CN' }
        '1.2.840.113549.1.9.1'  { return 'E' }
        default                 { return $Oid }
    }
}

function ConvertDerOidText {
    param([byte[]]$OidBytes)
    if ($null -eq $OidBytes -or $OidBytes.Length -eq 0) { return '' }
    $first = [int]$OidBytes[0]
    $parts = @([string][Math]::Floor($first / 40), [string]($first % 40))
    $v = 0
    for ($i = 1; $i -lt $OidBytes.Length; $i++) {
        $b = [int]$OidBytes[$i]
        $v = ($v -shl 7) -bor ($b -band 0x7F)
        if (-not ($b -band 0x80)) { $parts += [string]$v; $v = 0 }
    }
    return ($parts -join '.')
}

# ------------------------------------------------------------
#  证书文件读取
# ------------------------------------------------------------
function Get-CertificateFromFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw (Get-CertText 'err.file.notfound' $Path) }
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    if ($ext -eq '.pfx' -or $ext -eq '.p12') { throw (Get-CertText 'err.is.pfx') }

    $bytes = [System.IO.File]::ReadAllBytes($Path)

    # 1) DER
    try {
        $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes)
        if ($c) { return $c }
    } catch { }

    # 2) PEM
    $text = Get-BytesAsText $bytes
    $blocks = @(Get-PemBlocks $text)
    $cb = $blocks | Where-Object { $_.Label -match 'CERTIFICATE' } | Select-Object -First 1
    if ($cb) {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([System.Convert]::FromBase64String($cb.Base64))
    }
    throw (Get-CertText 'err.cert.unreadable' $Path)
}

function Get-AllCertificatesFromFile {
    <# 返回文件里所有证书 (叶子 + 链)。支持 PEM / DER / PKCS#7 #>
    param([string]$Path)
    $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    if (-not (Test-Path -LiteralPath $Path)) { return $col }

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $text = Get-BytesAsText $bytes
    $blocks = @(Get-PemBlocks $text)

    if ($blocks.Count -gt 0) {
        foreach ($b in $blocks) {
            if ($b.Label -notmatch 'CERTIFICATE') { continue }
            try {
                [void]$col.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
                    [System.Convert]::FromBase64String($b.Base64)))
            } catch { }
        }
    } else {
        try { $col.Import([byte[]]$bytes) } catch { }
        if ($col.Count -eq 0) {
            try { [void]$col.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes)) } catch { }
        }
    }
    return $col
}

# ------------------------------------------------------------
#  证书 / 私钥匹配与来源
# ------------------------------------------------------------
function Get-RsaFromCert {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    if (-not $Cert) { return $null }
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
        if ($rsa) { return $rsa }
    } catch { }
    try {
        if ($Cert.PrivateKey) { return $Cert.PrivateKey }
    } catch { }   # .NET Core 上 PrivateKey 属性会抛 PlatformNotSupported
    return $null
}

function Get-RsaPublicParameters {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)
    if (-not $pub) { return $null }
    try { return $pub.ExportParameters($false) } finally { try { $pub.Dispose() } catch { } }
}

function Test-KeyMatchesCert {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [System.Security.Cryptography.RSAParameters]$Params
    )
    try {
        $certParams = Get-RsaPublicParameters $Cert
        if (-not $certParams -or -not $Params.Modulus) { return $false }
        return ((Test-BytesEqual $certParams.Modulus $Params.Modulus) -and
                (Test-BytesEqual $certParams.Exponent $Params.Exponent))
    } catch {
        return $false
    }
}

function Test-KeyInfoMatchesCert {
    <# 任意类型的私钥是否与证书公钥配对。
       RSA 比模数+指数; ECDSA 比未压缩公钥点 (04||X||Y)。
       后量子证书暂时无法在这里校验 —— 直接说明, 不假装成功。 #>
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        $KeyInfo
    )
    if (-not $Cert -or -not $KeyInfo) { return $false }
    try {
        switch ($KeyInfo.KeyType) {
            'rsa' { return (Test-KeyMatchesCert -Cert $Cert -Params $KeyInfo.Key.ExportParameters($false)) }
            'ecdsa' {
                $q = $KeyInfo.Key.ExportParameters($false).Q
                $mine = Join-Bytes @([byte[]]@(0x04), $q.X, $q.Y)
                $theirs = $Cert.PublicKey.EncodedKeyValue.RawData
                return (Test-BytesEqual $mine $theirs)
            }
        }
    } catch {
        return $false
    }
    throw (Get-CertText 'err.key.match.unsupported' $KeyInfo.Label)
}

function Get-CertSummary {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    $lines = @()
    $lines += (Get-CertText 'cert.subject')   + ': ' + $Cert.Subject
    $lines += (Get-CertText 'cert.issuer')    + ': ' + $Cert.Issuer
    $lines += (Get-CertText 'cert.serial')    + ': ' + $Cert.SerialNumber
    $lines += (Get-CertText 'cert.thumb')     + ': ' + $Cert.Thumbprint
    $lines += (Get-CertText 'cert.validity')  + ': ' + $Cert.NotBefore.ToString('yyyy-MM-dd HH:mm:ss') +
              '  ~  ' + $Cert.NotAfter.ToString('yyyy-MM-dd HH:mm:ss')
    $left = ($Cert.NotAfter - (Get-Date)).Days
    $suffix = ''
    if ($left -lt 0) { $suffix = '  ' + (Get-CertText 'cert.expired') }
    elseif ($left -lt 30) { $suffix = '  ' + (Get-CertText 'cert.expiring') }
    $lines += (Get-CertText 'cert.daysleft') + ': ' + $left + $suffix
    $lines += (Get-CertText 'cert.hasprivatekey') + ': ' + $Cert.HasPrivateKey

    $sig = ''
    try { $sig = $Cert.SignatureAlgorithm.FriendlyName } catch { }
    if (-not $sig) { try { $sig = $Cert.SignatureAlgorithm.Value } catch { } }
    if ($sig) { $lines += (Get-CertText 'cert.sigalg') + ': ' + $sig }

    $lines += ''
    $lines += '--- ' + (Get-CertText 'cert.extensions') + ' ---'
    foreach ($e in $Cert.Extensions) {
        $n = ''
        try { $n = $e.Oid.FriendlyName } catch { }
        if (-not $n) { try { $n = $e.Oid.Value } catch { } }
        $lines += ('[' + $e.Oid.Value + '] ' + $n)
        try {
            foreach ($l in ($e.Format($false) -split "`r?`n")) {
                if ($l.Trim() -ne '') { $lines += ('    ' + $l.Trim()) }
            }
        } catch { }
    }
    return ($lines -join "`n")
}

# ------------------------------------------------------------
#  证书反解: 从已签发证书提取「续期申请」所需的全部信息
#  (证书本身就是申请信息的存档: 主题 / SAN / EKU / 密钥长度 / 签名哈希)
# ------------------------------------------------------------
function Get-CertExtensionRawData {
    <# 取指定扩展的内层 DER (extnValue); 不存在返回 $null #>
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [string]$Oid
    )
    if (-not $Cert -or -not $Cert.Extensions) { return $null }
    foreach ($e in $Cert.Extensions) {
        if ($e.Oid.Value -eq $Oid) {
            $raw = $e.RawData
            if ($raw -and $raw.Length -gt 0) { return ,([byte[]]$raw) }
        }
    }
    return $null
}

function ConvertFrom-DerIpAddress {
    <# GeneralName iPAddress 的字节 -> 点分 / 冒号分文本 #>
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or ($Bytes.Length -ne 4 -and $Bytes.Length -ne 16)) { return '' }
    try { return ([System.Net.IPAddress]::new([byte[]]$Bytes)).ToString() } catch { return '' }
}

function ConvertFrom-DerUpnOtherName {
    <# otherName [0] EXPLICIT { SEQUENCE { type-id OID, value [0] { UTF8String } } }
       只有 UPN (1.3.6.1.4.1.311.20.2.3) 能还原成 upn=..., 其它 otherName 返回 '' #>
    param([byte[]]$Value)
    try {
        $p = 0
        $seq = Read-DerElement $Value ([ref]$p)
        if ($seq.Tag -ne 0x30) { return '' }
        $q = 0
        $oid = Read-DerElement $seq.Value ([ref]$q)
        if ($oid.Tag -ne 0x06) { return '' }
        if ((ConvertDerOidText $oid.Value) -ne '1.3.6.1.4.1.311.20.2.3') { return '' }
        $wrap = Read-DerElement $seq.Value ([ref]$q)
        if ($wrap.Tag -ne 0xA0) { return '' }
        $s = 0
        $str = Read-DerElement $wrap.Value ([ref]$s)
        return (Get-BytesAsText $str.Value)
    } catch { return '' }
}

function ConvertFrom-SanDer {
    <# SAN 扩展 DER -> 与 New-SanExtensionDer 输入同格式的条目列表
       (dns=/ipaddress=/email=/upn=/URL=), 可直接回填表单或再生成 #>
    param([byte[]]$Der)
    $out = @()
    if ($null -eq $Der -or $Der.Length -lt 2) { return $out }
    try {
        $p = 0
        $seq = Read-DerElement $Der ([ref]$p)
        if ($seq.Tag -ne 0x30) { return $out }
        $q = 0
        while ($q -lt $seq.Value.Length) {
            $gn = Read-DerElement $seq.Value ([ref]$q)
            switch ($gn.Tag) {
                0x81 { $out += ('email=' + (Get-BytesAsText $gn.Value)) }
                0x82 { $out += ('dns=' + (Get-BytesAsText $gn.Value)) }
                0x86 { $out += ('URL=' + (Get-BytesAsText $gn.Value)) }
                0x87 {
                    $ip = ConvertFrom-DerIpAddress $gn.Value
                    if ($ip -ne '') { $out += ('ipaddress=' + $ip) }
                }
                0xA0 {
                    $u = ConvertFrom-DerUpnOtherName $gn.Value
                    if ($u -ne '') { $out += ('upn=' + $u) }
                }
            }
        }
    } catch { }
    return $out
}

function ConvertFrom-EkuDer {
    <# EKU 扩展 DER (SEQUENCE OF OID) -> OID 文本列表 #>
    param([byte[]]$Der)
    $out = @()
    if ($null -eq $Der -or $Der.Length -lt 2) { return $out }
    try {
        $p = 0
        $seq = Read-DerElement $Der ([ref]$p)
        if ($seq.Tag -ne 0x30) { return $out }
        $q = 0
        while ($q -lt $seq.Value.Length) {
            $o = Read-DerElement $seq.Value ([ref]$q)
            if ($o.Tag -eq 0x06) {
                $t = ConvertDerOidText $o.Value
                if ($t -ne '') { $out += $t }
            }
        }
    } catch { }
    return $out
}

function Get-CertificateKeySize {
    <# RSA 返回模长位数, ECDSA 返回曲线位数 (256/384/521), 后量子返回 0 #>
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    $info = Get-CertKeyInfo $Cert
    if ($info.KeySize -gt 0) { return $info.KeySize }
    $parms = Get-RsaPublicParameters $Cert
    if (-not $parms -or -not $parms.Modulus) { return 0 }
    return ($parms.Modulus.Length * 8)
}

function ConvertFrom-SignatureOidToHash {
    <# 签名算法 OID -> 我们支持的哈希名; 未知返回 '' (调用方回落到 SHA256) #>
    param([string]$Oid)
    switch ([string]$Oid) {
        '1.2.840.113549.1.1.5'  { return 'SHA1' }
        '1.2.840.113549.1.1.11' { return 'SHA256' }
        '1.2.840.113549.1.1.12' { return 'SHA384' }
        '1.2.840.113549.1.1.13' { return 'SHA512' }
        '1.3.14.3.2.29'         { return 'SHA1' }
        default                 { return '' }
    }
}

function Get-CertificateProfile {
    <# 从证书反解续期申请所需的全部字段。只读, 不改证书。
       返回的对象可直接喂给 New-CsrRequest 的对应参数。 #>
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    if (-not $Cert) { throw (Get-CertText 'err.cert.unreadable' '') }

    $fields = @{ CN = ''; O = ''; OU = ''; L = ''; S = ''; C = ''; E = '' }
    $extraDn = @()
    foreach ($f in @(ConvertFrom-DnDerFields ([byte[]]$Cert.SubjectName.RawData))) {
        if ($fields.ContainsKey($f.Key)) {
            if ($fields[$f.Key] -eq '') { $fields[$f.Key] = $f.Value }
            else { $extraDn += ($f.Key + '=' + $f.Value) }
        } else {
            $extraDn += ($f.Key + '=' + $f.Value)
        }
    }

    $san = @()
    $sanDer = Get-CertExtensionRawData $Cert '2.5.29.17'
    if ($sanDer) { $san = @(ConvertFrom-SanDer $sanDer) }

    $eku = @()
    $ekuDer = Get-CertExtensionRawData $Cert '2.5.29.37'
    if ($ekuDer) { $eku = @(ConvertFrom-EkuDer $ekuDer) }

    $ku = @()
    $kuDer = Get-CertExtensionRawData $Cert '2.5.29.15'
    if ($kuDer) { $ku = @(ConvertFrom-KeyUsageDer $kuDer) }

    $hash = ''
    try { $hash = ConvertFrom-SignatureOidToHash $Cert.SignatureAlgorithm.Value } catch { }
    if ($hash -eq '') {
        # v1 证书 / 少见的算法 OID: 退回按友好名猜
        try {
            $fn = [string]$Cert.SignatureAlgorithm.FriendlyName
            if     ($fn -match 'sha512') { $hash = 'SHA512' }
            elseif ($fn -match 'sha384') { $hash = 'SHA384' }
            elseif ($fn -match 'sha256') { $hash = 'SHA256' }
            elseif ($fn -match 'sha1')   { $hash = 'SHA1' }
        } catch { }
    }

    $daysLeft = 0
    try { $daysLeft = [int][Math]::Floor(($Cert.NotAfter - (Get-Date)).TotalDays) } catch { }

    $keyInfo = Get-CertKeyInfo $Cert

    return [PSCustomObject]@{
        Fields        = $fields
        ExtraDn       = $extraDn
        San           = $san
        Eku           = $eku
        KeyUsage      = $ku
        KeySize       = $keyInfo.KeySize
        KeyType       = $keyInfo.KeyType
        KeyLabel      = $keyInfo.Label
        Curve         = $keyInfo.Curve
        PqcAlgorithm  = $keyInfo.PqcAlgorithm
        Hash          = $hash
        SubjectText   = (ConvertFrom-DnDer ([byte[]]$Cert.SubjectName.RawData))
        Issuer        = $Cert.Issuer
        Serial        = $Cert.SerialNumber
        Thumbprint    = $Cert.Thumbprint
        NotBefore     = $Cert.NotBefore
        NotAfter      = $Cert.NotAfter
        DaysLeft      = $daysLeft
        HasPrivateKey = $Cert.HasPrivateKey
    }
}

function Get-NearestKeySize {
    <# 把任意密钥长度收拢到界面/CLI 支持的 2048 / 3072 / 4096。
       只向上取整 —— 续期时把 3000 位悄悄降成 2048 属于降低安全性, 
       宁可升到 3072 让用户自己决定。 #>
    param([int]$Size)
    if ($Size -gt 3072) { return 4096 }
    if ($Size -gt 2048) { return 3072 }
    return 2048
}

function Get-CertificateProfileText {
    <# 反解结果的文字摘要 (CLI 打印 / GUI 日志共用) #>
    param($Profile)
    if (-not $Profile) { return '' }
    $lines = @()
    $lines += (Get-CertText 'cert.subject') + ': ' + $Profile.SubjectText
    $lines += (Get-CertText 'renew.label.san') + ': ' + $Profile.San.Count + '  ' + ($Profile.San -join '; ')
    $lines += (Get-CertText 'renew.label.eku') + ': ' + $Profile.Eku.Count + '  ' + ($Profile.Eku -join ', ')
    $kuList = @($Profile.KeyUsage)
    $lines += (Get-CertText 'renew.label.keyusage') + ': ' + $kuList.Count + '  ' + (Format-KeyUsageText $kuList)
    # 密钥那一行: 有 KeyLabel 就写算法本身 (ECDSA P-384 / ML-DSA-65), 比 "384 bit" 有信息量
    if ($Profile.KeyLabel) { $lines += (Get-CertText 'renew.label.keytype') + ': ' + $Profile.KeyLabel }
    else { $lines += (Get-CertText 'renew.label.keysize') + ': ' + $Profile.KeySize + ' bit' }
    $hashText = $Profile.Hash
    if ($hashText -eq '') { $hashText = '(unknown)' }
    $lines += (Get-CertText 'renew.label.hash') + ': ' + $hashText
    $lines += (Get-CertText 'cert.validity') + ': ' +
              $Profile.NotBefore.ToString('yyyy-MM-dd') + '  ~  ' + $Profile.NotAfter.ToString('yyyy-MM-dd')
    $lines += (Get-CertText 'cert.daysleft') + ': ' + $Profile.DaysLeft
    if ($Profile.ExtraDn.Count -gt 0) {
        $lines += (Get-CertText 'renew.extra.dn') + ': ' + ($Profile.ExtraDn -join ', ')
    }
    return ($lines -join "`n")
}

# ------------------------------------------------------------
#  批量续期 (一个目录一次做完)
# ------------------------------------------------------------
function Test-IsPrivateKeyTextFile {
    <# 这个 PEM 文本文件到底是"私钥"还是"证书"?
       扫描 nginx / apache 的证书目录时, 每个 key.pem 都会被当成证书尝试解析,
       结果是满屏"读不出来"的假错误 —— 先按 PEM 头把私钥排除掉。
       读不了的文件返回 $false, 让调用方去报真正的错。 #>
    param([string]$Path)
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    if (@('.pem', '.crt', '.cer') -notcontains $ext) { return $false }
    try {
        $head = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::ASCII)
        if ($head.Length -gt 4096) { $head = $head.Substring(0, 4096) }
        if ($head -notmatch '-----BEGIN') { return $false }
        if ($head -match '-----BEGIN CERTIFICATE-----') { return $false }
        if ($head -match '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----') { return $true }
        return $false
    } catch {
        return $false
    }
}

function Get-CertificateSourceFiles {
    <# 列出一个目录 (或单个文件) 里能当证书读的东西。
       只按扩展名初筛, 私钥文件排除掉, 结果按路径排序保证顺序稳定 (报告可复现)。 #>
    param([string]$Path, [switch]$Recurse)

    if (-not (Test-Path -LiteralPath $Path)) { throw (Get-CertText 'err.file.notfound' $Path) }
    $exts = @('.cer', '.crt', '.pem', '.pfx', '.p12', '.der')

    $item = Get-Item -LiteralPath $Path
    if ($item.PSIsContainer) {
        $candidates = @(Get-ChildItem -LiteralPath $Path -Recurse:$Recurse | Where-Object { -not $_.PSIsContainer })
    } else {
        $candidates = @($item)
    }

    $hits = @()
    foreach ($f in $candidates) {
        if ($exts -notcontains $f.Extension.ToLowerInvariant()) { continue }
        if (Test-IsPrivateKeyTextFile $f.FullName) { continue }
        $hits += $f
    }
    return @($hits | Sort-Object FullName)
}

function Get-CertificateFromAnyFile {
    <# 一次性读 PFX / CER / PEM。PFX 没私钥时退回取第一个证书 —— 
       续期只需要公钥信息, 没有私钥照样能续。 #>
    param([string]$Path, [string]$Password = '')

    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    if ($ext -eq '.pfx' -or $ext -eq '.p12') {
        $pfx = ConvertFrom-PfxFile -Path $Path -Password $Password
        $cert = $pfx.Leaf
        if (-not $cert -and $pfx.All.Count -gt 0) { $cert = $pfx.All[0] }
        return $cert
    }
    return (Get-CertificateFromFile $Path)
}

function Invoke-BatchRenew {
    <# 批量续期: 扫描目录里所有证书, 各自反解申请信息并生成新 CSR + 新私钥。
       ★ 单个证书失败不中断整批 —— 用错密码读一个 PFX 不该让另外 20 个也白跑。
       ★ 按指纹去重: 同一张证书既有 .cer 又有 .pfx 时只做一次。
       ★ 结果对象同时供 CLI 打印、GUI 日志和 CSV 报告使用。 #>
    param(
        [string]$Path,
        [string]$OutDirectory = '',
        [string]$Password = '',
        [int]$KeySize = 0,
        [string]$Hash = '',
        [string]$KeyFormat = '',
        [string]$KeyType = '',
        [string]$Curve = '',
        [string]$PqcAlgorithm = '',
        [switch]$Recurse,
        [switch]$Force,
        [switch]$DryRun,
        [scriptblock]$OnProgress
    )

    $files = @(Get-CertificateSourceFiles -Path $Path -Recurse:$Recurse)
    if ($files.Count -eq 0) { throw (Get-CertText 'renew.batch.none') }

    if ($OutDirectory -eq '') {
        $item = Get-Item -LiteralPath $Path
        $baseDir = $item.FullName
        if (-not $item.PSIsContainer) { $baseDir = $item.DirectoryName }
        $OutDirectory = Join-Path $baseDir 'renewed'
    }
    $OutDirectory = [System.IO.Path]::GetFullPath($OutDirectory)
    if (-not $DryRun -and -not (Test-Path -LiteralPath $OutDirectory)) {
        [void](New-Item -ItemType Directory -Path $OutDirectory -Force)
    }

    $results = New-Object System.Collections.ArrayList
    $seenByThumb = @{}
    $usedNames = @{}
    $n = 0

    foreach ($f in $files) {
        $n++
        $res = [PSCustomObject]@{
            Source   = $f.FullName
            Subject  = ''
            CN       = ''
            NotAfter = $null
            DaysLeft = 0
            SanCount = 0
            EkuCount = 0
            KeySize  = 0
            KeyType  = ''
            KeyLabel = ''
            Hash     = ''
            Status   = 'failed'
            CsrPath  = ''
            KeyPath  = ''
            Message  = ''
        }

        try {
            $cert = Get-CertificateFromAnyFile -Path $f.FullName -Password $Password
            if (-not $cert) { throw (Get-CertText 'err.cert.unreadable' $f.FullName) }

            if ($seenByThumb.ContainsKey($cert.Thumbprint)) {
                $prev = $seenByThumb[$cert.Thumbprint]
                $res.Status = 'duplicate'
                $res.Subject = $prev.Subject
                $res.CN = $prev.CN
                $res.NotAfter = $prev.NotAfter
                $res.DaysLeft = $prev.DaysLeft
                $res.Message = $prev.Source
                [void]$results.Add($res)
                if ($OnProgress) { & $OnProgress $res $n $files.Count }
                continue
            }
            $seenByThumb[$cert.Thumbprint] = $res

            $prof = Get-CertificateProfile $cert
            $res.Subject = $prof.SubjectText
            $res.NotAfter = $prof.NotAfter
            $res.DaysLeft = $prof.DaysLeft
            $res.SanCount = $prof.San.Count
            $res.EkuCount = $prof.Eku.Count

            $cn = [string]$prof.Fields['CN']
            if ($cn -eq '') { $cn = [System.IO.Path]::GetFileNameWithoutExtension($f.Name) }
            $res.CN = $cn

            $san = @($prof.San)
            $eku = @($prof.Eku)
            if ($eku.Count -eq 0) { $eku = @('1.3.6.1.5.5.7.3.2') }

            $size = Get-NearestKeySize $prof.KeySize
            if ($KeySize -gt 0) { $size = $KeySize }
            $hashName = $Hash
            if ($hashName -eq '') { $hashName = $prof.Hash }
            if ($hashName -eq '') { $hashName = 'SHA256' }
            $hashName = $hashName.ToUpperInvariant()
            if ($hashName -eq 'SHA1') { $hashName = 'SHA256' }

            # 密钥类型默认沿用旧证书 (RSA 换回 RSA, ECDSA 换回同曲线), 显式参数才覆盖
            $certKey = Get-CertKeyInfo $cert
            $wantType = $KeyType
            if ($wantType -eq '') { $wantType = $certKey.KeyType }
            if ($wantType -eq '' -or $wantType -eq 'unknown') { $wantType = 'rsa' }
            $wantCurve = $Curve
            if ($wantCurve -eq '') { $wantCurve = $certKey.Curve }
            $wantPqc = $PqcAlgorithm
            if ($wantPqc -eq '') { $wantPqc = $certKey.PqcAlgorithm }

            $res.KeyType = (Resolve-KeyType $wantType)
            $res.Hash = $hashName

            $baseName = Get-SafeFileName $cn
            $name = $baseName
            $suffix = 2
            while ($usedNames.ContainsKey($name.ToLowerInvariant())) {
                $name = $baseName + '-' + $suffix
                $suffix++
            }
            $usedNames[$name.ToLowerInvariant()] = $true

            $csrPath = Join-Path $OutDirectory ($name + '.csr')
            $keyPath = Join-Path $OutDirectory ($name + '.key')
            $res.CsrPath = $csrPath
            $res.KeyPath = $keyPath

            if ($DryRun) {
                $res.Status = 'planned'
            } elseif ((-not $Force) -and ((Test-Path -LiteralPath $csrPath) -or (Test-Path -LiteralPath $keyPath))) {
                $res.Status = 'exists'
                $res.Message = $csrPath
            } else {
                $flds = @{}
                foreach ($k in @('CN', 'O', 'OU', 'L', 'S', 'C', 'E')) {
                    $v = [string]$prof.Fields[$k]
                    if ($k -eq 'CN') { $v = $cn }
                    if ($v -ne '') { $flds[$k] = $v }
                }
                $ku = @($prof.KeyUsage)
                $keyInfo = New-CsrKey -KeyType $wantType -KeySize $size -Curve $wantCurve -PqcAlgorithm $wantPqc
                try {
                    $req = New-CsrRequest -Fields $flds -EkuOids $eku -SanEntries $san -KeyUsage $ku `
                               -HashAlgorithm $hashName -KeyInfo $keyInfo
                    $res.KeySize = $keyInfo.KeySize
                    $res.KeyLabel = $req.KeyLabel
                    Write-TextFileNoBom $csrPath $req.Pem
                    Write-TextFileNoBom $keyPath (Export-CsrKeyText $keyInfo $KeyFormat)
                } finally {
                    try { $keyInfo.Key.Dispose() } catch { }
                }
                $res.Status = 'renewed'
            }
        } catch {
            $res.Status = 'failed'
            # .NET 的异常消息常带换行, 会把日志/报告的一行拆成两行
            $msg = [string]$_.Exception.Message
            $msg = ($msg -replace '\s*\r?\n\s*', ' ').Trim()
            # PFX 失败最常见的原因就是缺密码 / 密码不对, 不点明的话
            # 用户只看到一句"读不出来", 很难想到是密码问题
            $ext = [System.IO.Path]::GetExtension($f.FullName).ToLowerInvariant()
            if (@('.pfx', '.p12') -contains $ext) { $msg = $msg + (Get-CertText 'renew.batch.pfxhint') }
            $res.Message = $msg
        }

        [void]$results.Add($res)
        if ($OnProgress) { & $OnProgress $res $n $files.Count }
    }

    return $results.ToArray()
}

function Get-BatchRenewSummaryText {
    <# 批量结果的汇总行 (CLI 与 GUI 共用)。
       -DryRun 时改为报"计划续期 N" —— 预演一个文件都没写, 说"成功 N"会误导。 #>
    param([object[]]$Results, [switch]$DryRun)
    $renewed = 0; $planned = 0; $exists = 0; $dup = 0; $failed = 0
    foreach ($r in @($Results)) {
        switch ($r.Status) {
            'renewed'   { $renewed++ }
            'planned'   { $planned++ }
            'exists'    { $exists++ }
            'duplicate' { $dup++ }
            'failed'    { $failed++ }
        }
    }
    if ($DryRun) {
        return (Get-CertText 'cli.renewbatch.summary.dry' $planned $exists $dup $failed)
    }
    return (Get-CertText 'cli.renewbatch.summary' $renewed $exists $dup $failed)
}

function Write-BatchRenewReport {
    <# 把批量结果写成 CSV。用 UTF8 (带 BOM), Excel 直接双击打开中文不乱码。 #>
    param([object[]]$Results, [string]$Path)

    $rows = @()
    foreach ($r in @($Results)) {
        $expiry = ''
        if ($r.NotAfter) { $expiry = $r.NotAfter.ToString('yyyy-MM-dd') }
        $rows += [PSCustomObject]@{
            Status   = $r.Status
            Subject  = $r.Subject
            CN       = $r.CN
            NotAfter = $expiry
            DaysLeft = $r.DaysLeft
            SanCount = $r.SanCount
            EkuCount = $r.EkuCount
            KeySize  = $r.KeySize
            KeyType  = $r.KeyLabel
            Hash     = $r.Hash
            Source   = $r.Source
            Csr      = $r.CsrPath
            Key      = $r.KeyPath
            Message  = $r.Message
        }
    }
    if ($rows.Count -eq 0) { return }

    $parent = [System.IO.Path]::GetDirectoryName($Path)
    if ($parent -ne '' -and -not (Test-Path -LiteralPath $parent)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}

# ------------------------------------------------------------
#  PFX 读写
# ------------------------------------------------------------
function Get-PfxLoadFlags {
    <# 读 PFX 时的密钥存储标志。
       ★ .NET Framework 4.8 上 EphemeralKeySet 导入进来的私钥【不可再导出】
         (实测), 所以只有 .NET Core 才用临时密钥集。
         .NET Core 用临时密钥集可以避免把私钥写进当前用户的密钥存储。 #>
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    if (Test-IsCoreEdition) {
        try {
            $flags = $flags -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
        } catch { }
    }
    return $flags
}

function ConvertFrom-PfxFile {
    param([string]$Path, [string]$Password)
    if (-not (Test-Path -LiteralPath $Path)) { throw (Get-CertText 'err.file.notfound' $Path) }

    $col = $null
    $lastErr = $null
    $candidates = @((Get-PfxLoadFlags), ([System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet))
    foreach ($flags in $candidates) {
        try {
            $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $c.Import($Path, $Password, $flags)
            if ($c.Count -gt 0) { $col = $c; break }
        } catch { $lastErr = $_ }
    }
    if (-not $col) {
        $msg = if ($lastErr) { $lastErr.Exception.Message } else { '' }
        throw (Get-CertText 'err.pfx.load' $msg)
    }

    $all = @($col)
    $leaf = $all | Where-Object { $_.HasPrivateKey } | Select-Object -First 1
    $chain = @()
    foreach ($c in $all) {
        if (-not $leaf -or $c.Thumbprint -ne $leaf.Thumbprint) { $chain += $c }
    }

    $parms = $null
    if ($leaf) {
        $rsa = Get-RsaFromCert $leaf
        if ($rsa) {
            try { $parms = $rsa.ExportParameters($true) } catch { }
            try { $rsa.Dispose() } catch { }
        }
    }

    return [PSCustomObject]@{
        All     = $all
        Leaf    = $leaf
        Chain   = $chain
        Params  = $parms
        Count   = $all.Count
    }
}

function New-RsaForPfxExport {
    <# 生成用于 PFX 导出的 RSA 对象。
       Windows: 用 CSP (PROV_RSA_AES) 命名容器 —— 这是唯一能保证
                「PFX 的私钥以后还能再导出」的做法 (见使用说明)。
       其它平台: 用 RSA.Create() (OpenSSL 实现) 即可。
       返回 @{ Rsa; Cleanup } #>
    param(
        [System.Security.Cryptography.RSAParameters]$Params,
        [switch]$Portable
    )

    # -Portable 强制走"不用 CSP 容器"的路径 (等价于非 Windows 平台的行为)。
    # .NET Framework 上这条路产出的是"私钥不可再导出"的 PFX, 属于已知限制,
    # 与其静默产出一个以后没法备份的证书, 不如直接报错说清楚。
    if ($Portable -and (Test-IsWindowsHost) -and -not (Test-IsCoreEdition)) {
        throw (Get-CertText 'err.pfx.portable.framework')
    }

    if (-not $Portable -and (Test-IsWindowsHost) -and
        (Get-Command New-RsaWithCspContainer -ErrorAction SilentlyContinue)) {
        $rsa = New-RsaWithCspContainer
        $rsa.ImportParameters($Params)
        return [PSCustomObject]@{
            Rsa = $rsa
            Cleanup = {
                param($r)
                try { $r.PersistKeyInCsp = $false } catch { }
                try { $r.Clear() } catch { }
                try { $r.Dispose() } catch { }
            }
        }
    }

    $rsa = [System.Security.Cryptography.RSA]::Create()
    $rsa.ImportParameters($Params)
    return [PSCustomObject]@{
        Rsa = $rsa
        Cleanup = { param($r) try { $r.Dispose() } catch { } }
    }
}

function New-PfxFromCertAndKey {
    <# 证书 + 私钥参数 -> PFX 文件。返回到 PFX 的字节数。
       私钥来源二选一: -Params (RSAParameters, 老接口) 或 -KeyInfo (支持 ECDSA) #>
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [System.Security.Cryptography.RSAParameters]$Params = (New-Object System.Security.Cryptography.RSAParameters),
        [string]$PfxPath,
        [string]$Password,
        $Chain = @(),
        [switch]$Portable,
        $KeyInfo = $null
    )

    if (-not $Cert) { throw (Get-CertText 'err.cert.missing') }
    if ($KeyInfo -and $KeyInfo.KeyType -ne 'rsa') {
        return (New-PfxFromCertAndKeyObject -Cert $Cert -KeyInfo $KeyInfo -PfxPath $PfxPath -Password $Password -Chain $Chain)
    }
    if (-not $Params.Modulus) { throw (Get-CertText 'err.key.missing') }

    $holder = New-RsaForPfxExport -Params $Params -Portable:$Portable

    $rsa = $holder.Rsa
    try {
        $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($Cert, $rsa)
        if (-not $withKey.HasPrivateKey) { throw (Get-CertText 'err.pfx.nokey') }

        $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        [void]$col.Add($withKey)
        foreach ($c in @($Chain)) {
            if ($c -and $c.Thumbprint -ne $withKey.Thumbprint) { [void]$col.Add($c) }
        }

        $bytes = $col.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Password)
        if ($PfxPath) {
            $dir = [System.IO.Path]::GetDirectoryName($PfxPath)
            if ($dir -and -not [System.IO.Directory]::Exists($dir)) { [void][System.IO.Directory]::CreateDirectory($dir) }
            [System.IO.File]::WriteAllBytes($PfxPath, $bytes)
        }
        return $bytes.Length
    } finally {
        try { & $holder.Cleanup $rsa } catch { }
    }
}

function New-PfxFromCertAndKeyObject {
    <# ECDSA / 后量子私钥 + 证书 -> PFX。
       .NET Framework 的 RSA 路径靠命名 CSP 容器保证私钥可再导出; ECDSA 没有等价做法,
       在 Windows PowerShell 5.1 上导出会失败 —— 这时给出可照做的替代命令, 不静默产出坏 PFX。 #>
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        $KeyInfo,
        [string]$PfxPath,
        [string]$Password,
        $Chain = @()
    )
    $withKey = $null
    try {
        if ($KeyInfo.KeyType -eq 'ecdsa') {
            $withKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($Cert, $KeyInfo.Key)
        } else {
            $withKey = $Cert.CopyWithPrivateKey($KeyInfo.Key)
        }
    } catch {
        throw (Get-CertText 'err.pfx.copytkey' $KeyInfo.Label ($_.Exception.Message -replace '\s+', ' '))
    }
    if (-not $withKey -or -not $withKey.HasPrivateKey) { throw (Get-CertText 'err.pfx.nokey') }

    $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    [void]$col.Add($withKey)
    foreach ($c in @($Chain)) {
        if ($c -and $c.Thumbprint -ne $withKey.Thumbprint) { [void]$col.Add($c) }
    }

    try {
        $bytes = $col.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Password)
    } catch {
        throw (Get-CertText 'err.pfx.ec.export' $KeyInfo.Label ($_.Exception.Message -replace '\s+', ' '))
    }
    if ($PfxPath) {
        $dir = [System.IO.Path]::GetDirectoryName($PfxPath)
        if ($dir -and -not [System.IO.Directory]::Exists($dir)) { [void][System.IO.Directory]::CreateDirectory($dir) }
        [System.IO.File]::WriteAllBytes($PfxPath, $bytes)
    }
    return $bytes.Length
}

# ------------------------------------------------------------
#  输出辅助
# ------------------------------------------------------------
function New-MergedPemText {
    <# 证书(+链) + 私钥 -> 单个 PEM 文本。私钥来源: -Params (RSA) 或 -KeyInfo (任意类型) #>
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [System.Security.Cryptography.RSAParameters]$Params = (New-Object System.Security.Cryptography.RSAParameters),
        $Chain = @(),
        [string]$KeyFormat = 'Pkcs1',
        [switch]$NoChain,
        $KeyInfo = $null
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append((ConvertTo-PemCertificate $Cert))
    if (-not $NoChain) {
        foreach ($c in @($Chain)) {
            if ($c -and $c.Thumbprint -ne $Cert.Thumbprint) { [void]$sb.Append((ConvertTo-PemCertificate $c)) }
        }
    }
    if ($KeyInfo) { [void]$sb.Append((Export-CsrKeyText $KeyInfo $KeyFormat)) }
    else { [void]$sb.Append((ConvertTo-PemPrivateKey $Params $KeyFormat)) }
    return $sb.ToString()
}

function Get-SafeFileName {
    param([string]$Name, [int]$MaxLength = 80)
    $s = ([string]$Name).Trim()
    if ($s -eq '') { return 'certificate' }
    foreach ($ch in @('\', '/', ':', '*', '?', '"', '<', '>', '|')) { $s = $s.Replace($ch, '_') }
    $s = $s -replace '[\x00-\x1F]', '_'
    $s = $s -replace '\s+', '_'
    $s = $s.Trim('_', '.')
    if ($s -eq '') { $s = 'certificate' }
    if ($s.Length -gt $MaxLength) { $s = $s.Substring(0, $MaxLength) }
    return $s
}

function Get-DefaultOutputDirectory {
    $desktop = ''
    try { $desktop = [System.Environment]::GetFolderPath('Desktop') } catch { }
    if ($desktop -and (Test-Path -LiteralPath $desktop)) { return $desktop }
    try {
        $home2 = [System.Environment]::GetFolderPath('UserProfile')
        if ($home2 -and (Test-Path -LiteralPath $home2)) { return $home2 }
    } catch { }
    return (Get-Location).Path
}
