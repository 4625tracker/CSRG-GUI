#Requires -Version 5.1
<#
    tests\selftest.ps1  —  证书工具箱自检

    在 Windows PowerShell 5.1 与 PowerShell 7+ 上都能跑:
        powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\selftest.ps1
        pwsh -NoProfile -File .\tests\selftest.ps1

    退出码: 0 = 全部通过, 1 = 有失败
#>

param([switch]$Quiet)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'CertHelper.ps1')

$script:Pass = 0
$script:Fail = 0
$script:Failures = @()
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('certtool_selftest_' + [guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($tmp)

function Write-CiAnnotation {
    <# 在 GitHub Actions 上把失败项写成注解, 这样 review 页面就能直接看到,
       而且不用下载日志也能定位到具体是哪一项挂了。 #>
    param([string]$Text)
    if ($env:GITHUB_ACTIONS -ne 'true') { return }
    $oneLine = ($Text -replace "[\r\n]+", ' ')
    Write-Host ("::error file=tests/selftest.ps1::" + $oneLine)
}

function Check {
    param([string]$Name, [scriptblock]$Body)
    try {
        $r = & $Body
        if ($r -eq $false) { throw 'returned false' }
        $script:Pass++
        if (-not $Quiet) { Write-Host ("  PASS  " + $Name) -ForegroundColor Green }
    } catch {
        $script:Fail++
        $detail = $Name + ' [' + $_.Exception.GetType().Name + '] -> ' + $_.Exception.Message
        $script:Failures += $detail
        Write-Host ("  FAIL  " + $detail) -ForegroundColor Red
        Write-CiAnnotation $detail
    }
}

function New-TestCertPair {
    param([string]$Cn = 'test.example.com')
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    try {
        $parms = $rsa.ExportParameters($true)
        $dnDer = New-DistinguishedNameDer @{ CN = $Cn; O = 'Test Org'; C = 'CN' }
        $name = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new([byte[]]$dnDer)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            $name, $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $cert = $req.CreateSelfSigned([datetime]::UtcNow.AddDays(-1), [datetime]::UtcNow.AddDays(30))
    } finally {
        try { $rsa.Dispose() } catch { }
    }
    $pubOnly = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cert.RawData)
    return [PSCustomObject]@{ Cert = $pubOnly; Params = $parms }
}

Write-Host ''
Write-Host ('=== ' + (Get-CertText 'app.title') + ' self-test ===')
Write-Host ((Get-CertText 'app.platform') + ': ' + (Get-PlatformLabel))
Write-Host ''

# ------------------------------------------------------------
Write-Host '[1] i18n' -ForegroundColor Cyan

Check 'all keys resolve in zh and en' {
    $bad = @()
    foreach ($lang in @('zh', 'en')) {
        Set-CertLanguage $lang | Out-Null
        foreach ($k in (Get-CertAllTextKeys)) {
            $v = Get-CertText $k
            if ([string]::IsNullOrWhiteSpace($v)) { $bad += "${lang}:${k}" }
            elseif ($v -eq $k) { $bad += "${lang}:${k}" }
        }
    }
    if ($bad.Count -gt 0) { throw ('unresolved: ' + ($bad -join ', ')) }
    $true
}

Check 'format placeholders are consistent' {
    $bad = @()
    foreach ($k in (Get-CertAllTextKeys)) {
        $entry = (Get-CertTextTable)[$k]
        $zhN = ([regex]::Matches($entry[0], '\{\d+\}')).Count
        $enN = ([regex]::Matches($entry[1], '\{\d+\}')).Count
        if ($zhN -ne $enN) { $bad += $k }
    }
    if ($bad.Count -gt 0) { throw ('placeholder mismatch: ' + ($bad -join ', ')) }
    $true
}

Check 'every literal key used in code exists' {
    $defined = @{}
    foreach ($k in (Get-CertAllTextKeys)) { $defined[$k] = $true }

    $files = @(Get-ChildItem -Path $root -Filter *.ps1 -Recurse -File |
               Where-Object { $_.Name -notmatch '^_probe' -and $_.FullName -notlike '*\tests\*' })
    $missing = @()
    foreach ($f in $files) {
        $text = Get-BytesAsText ([System.IO.File]::ReadAllBytes($f.FullName))
        foreach ($m in [regex]::Matches($text, "(?:Get-CertText|(?<![\w-])T)\s+'([A-Za-z0-9._-]+)'")) {
            $key = $m.Groups[1].Value
            if (-not $defined.ContainsKey($key)) { $missing += ($f.Name + ':' + $key) }
        }
    }
    if ($missing.Count -gt 0) { throw ('undefined keys: ' + (($missing | Sort-Object -Unique) -join ', ')) }
    $true
}

Set-CertLanguage 'zh' | Out-Null

# ------------------------------------------------------------
Write-Host '[2] ASN.1 / DN' -ForegroundColor Cyan

Check 'DN DER with Chinese builds and round-trips' {
    $der = New-DistinguishedNameDer @{ CN = '测试证书'; O = '某某公司'; OU = '运维部'; C = 'CN'; E = 'a@example.com' }
    $text = ConvertFrom-DnDer $der
    return ($text -match 'CN=测试证书' -and $text -match 'O=某某公司' -and $text -match 'C=CN' -and $text -match 'E=a@example.com')
}

Check 'DN rejects empty subject' {
    try { $null = New-DistinguishedNameDer @{} ; return $false } catch { return $true }
}

Check 'OID encode/decode' {
    $der = ConvertTo-DerOid '1.3.6.1.5.5.7.3.2'
    $pos = 0
    $el = Read-DerElement $der ([ref]$pos)
    return ((ConvertDerOidText $el.Value) -eq '1.3.6.1.5.5.7.3.2')
}

Check 'invalid OID rejected' {
    try { $null = ConvertTo-DerOid '1.3.bad'; return $false } catch { return $true }
}

Check 'DER length encodes long form' {
    $b = ConvertTo-DerLength 300
    return ($b.Length -eq 3 -and $b[0] -eq 0x82 -and $b[1] -eq 0x01 -and $b[2] -eq 0x2C)
}

# ------------------------------------------------------------
Write-Host '[3] RSA key PEM' -ForegroundColor Cyan

Check 'PKCS#1 PEM round-trip' {
    $p = New-RsaKeyPair 2048
    $pem = ConvertTo-PemPrivateKey $p 'Pkcs1'
    if ($pem -notmatch 'BEGIN RSA PRIVATE KEY') { throw 'wrong label' }
    $back = ConvertFrom-PemPrivateKey $pem
    return ((Test-BigIntegerEqual $back.Modulus $p.Modulus) -and (Test-BigIntegerEqual $back.D $p.D))
}

Check 'PKCS#8 PEM round-trip' {
    $p = New-RsaKeyPair 2048
    $pem = ConvertTo-PemPrivateKey $p 'Pkcs8'
    if ($pem -notmatch 'BEGIN PRIVATE KEY') { throw 'wrong label' }
    $back = ConvertFrom-PemPrivateKey $pem
    return ((Test-BigIntegerEqual $back.Modulus $p.Modulus) -and (Test-BigIntegerEqual $back.D $p.D))
}

Check 'PKCS#1 survives a zero-padded private exponent' {
    # .NET Core 有时把 D 补成定长 (前面多一个 0x00), 而 DER INTEGER 是最短编码;
    # 解析回来必然短一个字节 —— 值相同就算通过 (2.2.1 CI 的偶发失败就是这个)
    $p = New-RsaKeyPair 2048
    $padded = $p
    $d2 = New-Object byte[] ($p.D.Length + 1)
    [System.Array]::Copy($p.D, 0, $d2, 1, $p.D.Length)
    $padded.D = $d2
    $pem = ConvertTo-PemPrivateKey $padded 'Pkcs1'
    $back = ConvertFrom-PemPrivateKey $pem
    return ((Test-BigIntegerEqual $back.D $p.D) -and ($back.D.Length -lt $padded.D.Length))
}

Check 'encrypted key is rejected with a hint' {
    $fake = "-----BEGIN ENCRYPTED PRIVATE KEY-----`nAAAA`n-----END ENCRYPTED PRIVATE KEY-----`n"
    try { $null = ConvertFrom-PemPrivateKey $fake; return $false }
    catch { return ($_.Exception.Message -match 'openssl|pkcs8|加密|ENCRYPTED') }
}

Check 'key file round-trip through disk' {
    $p = New-RsaKeyPair 2048
    $path = Join-Path $tmp 'k.pem'
    Write-TextFileNoBom $path (ConvertTo-PemPrivateKey $p 'Pkcs1')
    $back = Read-PrivateKeyFile $path
    return (Test-BytesEqual $back.Modulus $p.Modulus)
}

# ------------------------------------------------------------
Write-Host '[4] CSR' -ForegroundColor Cyan

Check 'CSR with SAN + EKU builds and parses' {
    $r = New-CsrRequest -Fields @{ CN = 'nas.example.com'; O = 'Test'; C = 'CN' } `
        -EkuOids @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1') `
        -SanEntries @('dns=nas.example.com', 'ipaddress=10.0.0.5', 'email=a@example.com', 'upn=user@example.com', 'URL=https://x.example.com') `
        -KeySize 2048 -HashAlgorithm SHA256
    try {
        if ($r.Der.Length -lt 400) { throw 'too small' }
        if ($r.Pem -notmatch 'BEGIN CERTIFICATE REQUEST') { throw 'bad PEM label' }
        $sum = Get-CsrSummaryText $r.Der
        return ($sum -match 'nas\.example\.com' -and $sum -match '2\.5\.29\.17' -and $sum -match '2\.5\.29\.37')
    } finally { try { $r.Rsa.Dispose() } catch { } }
}

Check 'CSR with Chinese subject parses back' {
    $r = New-CsrRequest -Fields @{ CN = '中文站点'; OU = '测试部' } -KeySize 2048
    try {
        $sum = Get-CsrSummaryText $r.Der
        return ($sum -match '中文站点' -and $sum -match '测试部')
    } finally { try { $r.Rsa.Dispose() } catch { } }
}

Check 'CSR rejects bad SAN type' {
    try {
        $null = New-CsrRequest -Fields @{ CN = 'x' } -SanEntries @('bogus=1.2.3.4')
        return $false
    } catch { return $true }
}

Check 'CSR rejects invalid IP' {
    try {
        $null = New-CsrRequest -Fields @{ CN = 'x' } -SanEntries @('ipaddress=999.1.1.1')
        return $false
    } catch { return $true }
}

# ------------------------------------------------------------
Write-Host '[5] PFX merge / split' -ForegroundColor Cyan

Check 'CSP container path: PFX is complete and re-exportable' {
    $pair = New-TestCertPair 'pfx-csp.example.com'
    $pfx = Join-Path $tmp 'csp.pfx'
    $size = New-PfxFromCertAndKey -Cert $pair.Cert -Params $pair.Params -PfxPath $pfx -Password 'test123'
    if ($size -le 0) { throw 'empty pfx' }
    $back = ConvertFrom-PfxFile -Path $pfx -Password 'test123'
    if (-not $back.Leaf) { throw 'no leaf with key after re-import' }
    if (-not $back.Params) { throw 'private key not re-exportable' }
    return (Test-BytesEqual $back.Params.Modulus $pair.Params.Modulus)
}

Check 'portable path: PFX is complete and re-exportable' {
    $pair = New-TestCertPair 'pfx-portable.example.com'
    $pfx = Join-Path $tmp 'portable.pfx'

    if (-not (Test-IsCoreEdition)) {
        # .NET Framework 上这条路已知会产出"私钥不可再导出"的 PFX,
        # 预期行为是明确拒绝, 而不是静默产出坏文件
        try {
            $null = New-PfxFromCertAndKey -Cert $pair.Cert -Params $pair.Params -PfxPath $pfx -Password 'test123' -Portable
            throw 'should have refused on .NET Framework'
        } catch {
            return ($_.Exception.Message -match 'Portable|Framework|再导出|export')
        }
    }

    $null = New-PfxFromCertAndKey -Cert $pair.Cert -Params $pair.Params -PfxPath $pfx -Password 'test123' -Portable
    $back = ConvertFrom-PfxFile -Path $pfx -Password 'test123'
    if (-not $back.Params) { throw 'private key not re-exportable' }
    return (Test-BytesEqual $back.Params.Modulus $pair.Params.Modulus)
}

Check 'key/cert mismatch is detected' {
    $a = New-TestCertPair 'a.example.com'
    $b = New-TestCertPair 'b.example.com'
    return ((Test-KeyMatchesCert -Cert $a.Cert -Params $b.Params) -eq $false)
}

Check 'mismatch cannot be merged into a PFX' {
    $a = New-TestCertPair 'a2.example.com'
    $b = New-TestCertPair 'b2.example.com'
    try { $null = New-PfxFromCertAndKey -Cert $a.Cert -Params $b.Params -PfxPath (Join-Path $tmp 'bad.pfx') -Password 'x'; return $false }
    catch { return $true }
}

Check 'PFX split extracts matching key' {
    $pair = New-TestCertPair 'split.example.com'
    $pfx = Join-Path $tmp 'split.pfx'
    $null = New-PfxFromCertAndKey -Cert $pair.Cert -Params $pair.Params -PfxPath $pfx -Password 'pw'
    $back = ConvertFrom-PfxFile -Path $pfx -Password 'pw'
    $pem = ConvertTo-PemPrivateKey $back.Params 'Pkcs1'
    $parsed = ConvertFrom-PemPrivateKey $pem
    return (Test-BytesEqual $parsed.Modulus $pair.Params.Modulus)
}

Check 'PFX with wrong password fails cleanly' {
    $pair = New-TestCertPair 'wrongpw.example.com'
    $pfx = Join-Path $tmp 'wrongpw.pfx'
    $null = New-PfxFromCertAndKey -Cert $pair.Cert -Params $pair.Params -PfxPath $pfx -Password 'right'
    try { $null = ConvertFrom-PfxFile -Path $pfx -Password 'wrong'; return $false }
    catch { return $true }
}

# ------------------------------------------------------------
Write-Host '[6] PEM bundle / cert I/O' -ForegroundColor Cyan

Check 'merged PEM contains cert and key' {
    $pair = New-TestCertPair 'bundle.example.com'
    $text = New-MergedPemText -Cert $pair.Cert -Params $pair.Params
    $blocks = @(Get-PemBlocks $text)
    $certCount = @($blocks | Where-Object { $_.Label -eq 'CERTIFICATE' }).Count
    $keyCount  = @($blocks | Where-Object { $_.Label -eq 'RSA PRIVATE KEY' }).Count
    return ($certCount -eq 1 -and $keyCount -eq 1)
}

Check 'certificate file read (PEM and DER)' {
    $pair = New-TestCertPair 'io.example.com'
    $pemPath = Join-Path $tmp 'io.pem'
    $derPath = Join-Path $tmp 'io.der'
    Write-TextFileNoBom $pemPath (ConvertTo-PemCertificate $pair.Cert)
    [System.IO.File]::WriteAllBytes($derPath, $pair.Cert.RawData)

    $c1 = Get-CertificateFromFile $pemPath
    $c2 = Get-CertificateFromFile $derPath
    return ($c1.Thumbprint -eq $pair.Cert.Thumbprint -and $c2.Thumbprint -eq $pair.Cert.Thumbprint)
}

Check 'cert summary renders' {
    $pair = New-TestCertPair 'summary.example.com'
    $s = Get-CertSummary $pair.Cert
    return ($s -match 'CN=summary\.example\.com' -and $s.Length -gt 50)
}

Check 'safe file name strips separators' {
    $n = Get-SafeFileName 'a/b:c*d?e"f<g>h|i j'
    return ($n -notmatch '[\\/:*?"<>| ]')
}

Check 'default output directory exists' {
    $d = Get-DefaultOutputDirectory
    return (Test-Path -LiteralPath $d)
}

# ------------------------------------------------------------
#  续期: 从已签发证书反解申请信息 (证书本身就是申请信息的存档)
# ------------------------------------------------------------
Write-Host '[7] renew from certificate' -ForegroundColor Cyan

function New-TestCertWithExtensions {
    <# 带 SAN + EKU 的自签证书, 用来模拟一张"已签发的真实证书" #>
    param([string]$Cn = 'renew.example.com')
    $fields = @{ CN = $Cn; O = 'Renew Org'; OU = 'Ops'; L = 'Shenzhen'; S = 'Guangdong'; C = 'CN'; E = 'ops@example.com' }
    $sanEntries = @(('dns=' + $Cn), ('dns=www.' + $Cn), 'ipaddress=10.20.30.40', 'upn=svc@example.com')
    $ekuOids = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2')
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    try {
        $dnDer = New-DistinguishedNameDer -Fields $fields
        $name = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new([byte[]]$dnDer)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            $name, $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
            '2.5.29.17', [byte[]](New-SanExtensionDer -Entries $sanEntries), $false))
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
            '2.5.29.37', [byte[]](New-EkuExtensionDer -Oids $ekuOids), $false))
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
            '2.5.29.15', [byte[]](New-KeyUsageExtensionDer -Usages @('digitalSignature', 'keyEncipherment')), $true))
        $cert = $req.CreateSelfSigned([datetime]::UtcNow.AddDays(-1), [datetime]::UtcNow.AddDays(90))
    } finally {
        try { $rsa.Dispose() } catch { }
    }
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cert.RawData)
}

Check 'DN fields come back structured' {
    $der = New-DistinguishedNameDer -Fields @{ CN = 'fields.example.com'; O = 'Org'; C = 'CN'; E = 'a@b.example' }
    $list = @(ConvertFrom-DnDerFields ([byte[]]$der))
    $map = @{}
    foreach ($f in $list) { $map[$f.Key] = $f.Value }
    return ($map['CN'] -eq 'fields.example.com' -and $map['O'] -eq 'Org' -and
            $map['C'] -eq 'CN' -and $map['E'] -eq 'a@b.example' -and $list.Count -eq 4)
}

Check 'profile reads subject, SAN and EKU' {
    $cert = New-TestCertWithExtensions
    $p = Get-CertificateProfile $cert
    $sanText = ($p.San -join ';')
    return ($p.Fields.CN -eq 'renew.example.com' -and
            $p.Fields.O -eq 'Renew Org' -and
            $p.Fields.C -eq 'CN' -and
            $p.San.Count -eq 4 -and
            $sanText -match 'ipaddress=10\.20\.30\.40' -and
            $sanText -match 'upn=svc@example\.com' -and
            $sanText -match 'dns=www\.renew\.example\.com' -and
            $p.Eku.Count -eq 2 -and
            ($p.Eku -contains '1.3.6.1.5.5.7.3.1') -and
            $p.KeySize -eq 2048)
}

Check 'profile hash follows the signature algorithm' {
    $cert = New-TestCertWithExtensions
    $p = Get-CertificateProfile $cert
    return ($p.Hash -eq 'SHA256' -and (ConvertFrom-SignatureOidToHash '1.2.840.113549.1.1.5') -eq 'SHA1' -and
            (ConvertFrom-SignatureOidToHash '1.2.840.113549.1.1.13') -eq 'SHA512' -and
            (ConvertFrom-SignatureOidToHash '9.9.9') -eq '')
}

Check 'profile text summarises the request' {
    $cert = New-TestCertWithExtensions
    $p = Get-CertificateProfile $cert
    $text = Get-CertificateProfileText $p
    $lines = @($text -split "`n")
    return ($lines.Count -ge 6 -and $text -match 'renew\.example\.com' -and $text -match '2048')
}

Check 'profile survives a PEM round-trip' {
    $cert = New-TestCertWithExtensions
    $path = Join-Path $tmp 'renew-source.cer'
    Write-TextFileNoBom $path (ConvertTo-PemCertificate $cert)
    $back = Get-CertificateFromFile $path
    $p = Get-CertificateProfile $back
    return ($p.Fields.CN -eq 'renew.example.com' -and $p.San.Count -eq 4 -and
            $p.Thumbprint -eq $cert.Thumbprint -and -not $p.HasPrivateKey)
}

Check 'usage rules follow the key type' {
    $smartcard = '1.3.6.1.4.1.311.20.2.2'
    $ok = (Test-EkuAllowedForKeyType $smartcard 'rsa') -and
          (-not (Test-EkuAllowedForKeyType $smartcard 'ecdsa')) -and
          (-not (Test-EkuAllowedForKeyType $smartcard 'mldsa')) -and
          (Test-EkuAllowedForKeyType '1.3.6.1.5.5.7.3.1' 'ecdsa') -and
          (Test-KeyUsageAllowedForKeyType 'keyEncipherment' 'rsa') -and
          (-not (Test-KeyUsageAllowedForKeyType 'keyEncipherment' 'ecdsa')) -and
          (-not (Test-KeyUsageAllowedForKeyType 'dataEncipherment' 'slhdsa')) -and
          (Test-KeyUsageAllowedForKeyType 'digitalSignature' 'ecdsa')
    return $ok
}

Check 'nearest key size rounds up to a supported value' {
    return ((Get-NearestKeySize 1024) -eq 2048 -and
            (Get-NearestKeySize 2048) -eq 2048 -and
            (Get-NearestKeySize 3000) -eq 3072 -and
            (Get-NearestKeySize 4096) -eq 4096 -and
            (Get-NearestKeySize 8192) -eq 4096)
}

# ------------------------------------------------------------
#  批量续期 (整个目录)
# ------------------------------------------------------------
Write-Host '[8] batch renewal' -ForegroundColor Cyan

function New-BatchFixtureDir {
    <# 造一个"证书目录": 2 张不同证书 + 1 个同证书副本 + 1 个坏证书 + 1 个私钥 PEM。
       私钥文件必须被扫描跳过, 否则扫 nginx 目录时每个 key.pem 都是一条假失败。 #>
    param([string]$Dir)
    [void][System.IO.Directory]::CreateDirectory($Dir)
    $a = New-TestCertWithExtensions -Cn 'batch-a.example.com'
    $b = New-TestCertWithExtensions -Cn 'batch-b.example.com'
    Write-TextFileNoBom (Join-Path $Dir 'a.cer') (ConvertTo-PemCertificate $a)
    Write-TextFileNoBom (Join-Path $Dir 'b.cer') (ConvertTo-PemCertificate $b)
    Write-TextFileNoBom (Join-Path $Dir 'a-copy.pem') (ConvertTo-PemCertificate $a)
    Write-TextFileNoBom (Join-Path $Dir 'broken.cer') "-----BEGIN CERTIFICATE-----`r`nAAAA`r`n-----END CERTIFICATE-----`r`n"
    Write-TextFileNoBom (Join-Path $Dir 'server.key') "-----BEGIN PRIVATE KEY-----`r`nAAAA`r`n-----END PRIVATE KEY-----`r`n"
    return $Dir
}

Check 'batch scan finds certificates and skips key files' {
    $dir = New-BatchFixtureDir (Join-Path $tmp 'batch_scan')
    $names = @(Get-CertificateSourceFiles -Path $dir | ForEach-Object { $_.Name })
    return ($names.Count -eq 4 -and $names -notcontains 'server.key' -and $names -contains 'broken.cer')
}

Check 'batch dry run plans everything and writes nothing' {
    $dir = New-BatchFixtureDir (Join-Path $tmp 'batch_dry')
    $out = Join-Path $tmp 'batch_dry_out'
    $res = @(Invoke-BatchRenew -Path $dir -OutDirectory $out -DryRun)
    $planned = @($res | Where-Object { $_.Status -eq 'planned' }).Count
    $dup = @($res | Where-Object { $_.Status -eq 'duplicate' }).Count
    $bad = @($res | Where-Object { $_.Status -eq 'failed' }).Count
    return ($res.Count -eq 4 -and $planned -eq 2 -and $dup -eq 1 -and $bad -eq 1 -and
            -not (Test-Path -LiteralPath $out))
}

Check 'batch writes one CSR and key per distinct certificate' {
    $dir = New-BatchFixtureDir (Join-Path $tmp 'batch_run')
    $out = Join-Path $tmp 'batch_run_out'
    $res = @(Invoke-BatchRenew -Path $dir -OutDirectory $out)
    $ok = @($res | Where-Object { $_.Status -eq 'renewed' })
    if ($ok.Count -ne 2) { throw ('renewed=' + $ok.Count) }
    foreach ($r in $ok) {
        if (-not (Test-Path -LiteralPath $r.CsrPath)) { throw ('csr missing: ' + $r.CsrPath) }
        if (-not (Test-Path -LiteralPath $r.KeyPath)) { throw ('key missing: ' + $r.KeyPath) }
    }
    $block = @(Get-PemBlocks (Get-FileText $ok[0].CsrPath))[0]
    $sum = Get-CsrSummaryText ([Convert]::FromBase64String($block.Base64))
    return ($sum -match '2\.5\.29\.17' -and $sum -match '2\.5\.29\.37' -and
            $sum -match 'batch-a\.example\.com')
}

Check 'batch skips existing outputs unless -Force' {
    $dir = New-BatchFixtureDir (Join-Path $tmp 'batch_exist')
    $out = Join-Path $tmp 'batch_exist_out'
    $null = Invoke-BatchRenew -Path $dir -OutDirectory $out
    $second = @(Invoke-BatchRenew -Path $dir -OutDirectory $out)
    $exists = @($second | Where-Object { $_.Status -eq 'exists' }).Count
    $third = @(Invoke-BatchRenew -Path $dir -OutDirectory $out -Force)
    $renewed = @($third | Where-Object { $_.Status -eq 'renewed' }).Count
    return ($exists -eq 2 -and $renewed -eq 2)
}

Check 'batch report CSV lists every input file' {
    $dir = New-BatchFixtureDir (Join-Path $tmp 'batch_csv')
    $out = Join-Path $tmp 'batch_csv_out'
    $res = @(Invoke-BatchRenew -Path $dir -OutDirectory $out)
    $csv = Join-Path $out 'renew-report.csv'
    Write-BatchRenewReport -Results $res -Path $csv
    $rows = @(Import-Csv -LiteralPath $csv)
    $cols = @($rows[0].PSObject.Properties.Name)
    return ($rows.Count -eq 4 -and ($cols -contains 'Status') -and ($cols -contains 'Csr') -and
            @($rows | Where-Object { $_.Status -eq 'failed' }).Count -eq 1)
}

# ------------------------------------------------------------
#  密钥用法 (KeyUsage / 2.5.29.15)
# ------------------------------------------------------------
Write-Host '[9] key usage' -ForegroundColor Cyan

function Get-TestHex {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { return '' }
    return (($Bytes | ForEach-Object { $_.ToString('X2') }) -join ' ')
}

Check 'key usage DER uses the RFC 5280 bit layout' {
    # digitalSignature=bit0, keyEncipherment=bit2 -> 1010 0000, 剩 5 个补零位
    $a = Get-TestHex (New-KeyUsageExtensionDer -Usages @('digitalSignature', 'keyEncipherment'))
    # keyCertSign=bit5, cRLSign=bit6 -> 0000 0110
    $b = Get-TestHex (New-KeyUsageExtensionDer -Usages @('keyCertSign', 'cRLSign'))
    return ($a -eq '03 02 05 A0' -and $b -eq '03 02 01 06')
}

Check 'key usage DER records the trailing unused bits' {
    # keyAgreement=bit4 + decipherOnly=bit8 → 两个字节, 最后 7 位是补零
    $h = Get-TestHex (New-KeyUsageExtensionDer -Usages @('keyAgreement', 'decipherOnly'))
    return ($h -eq '03 03 07 08 80')
}

Check 'key usage round-trips through DER' {
    $names = @('digitalSignature', 'keyAgreement', 'cRLSign')
    $der = New-KeyUsageExtensionDer -Usages $names
    $back = @(ConvertFrom-KeyUsageDer $der)
    return ($back.Count -eq 3 -and ($back -join ',') -eq ($names -join ','))
}

Check 'key usage rejects unknown and dependent bits' {
    $bad = 0
    try { $null = New-KeyUsageExtensionDer -Usages @('signEverything') } catch { $bad++ }
    # encipherOnly / decipherOnly 单独出现不符合 RFC 5280
    try { $null = New-KeyUsageExtensionDer -Usages @('decipherOnly') } catch { $bad++ }
    # 别名与大小写要认
    $ok = @(Resolve-KeyUsageNames @('NONREPUDIATION', 'CRL Sign'))
    return ($bad -eq 2 -and ($ok -join ',') -eq 'contentCommitment,cRLSign')
}

Check 'CSR carries the key usage extension' {
    $req = New-CsrRequest -Fields @{ CN = 'ku.example.com' } `
              -KeyUsage @('digitalSignature', 'keyEncipherment') -HashAlgorithm 'SHA256'
    try {
        $summary = Get-CsrSummaryText $req.Der
    } finally {
        try { $req.Rsa.Dispose() } catch { }
    }
    return ($summary -match '2\.5\.29\.15')
}

Check 'profile reports the key usage of a certificate' {
    $cert = New-TestCertWithExtensions 'ku-profile.example.com'
    $p = Get-CertificateProfile $cert
    $ku = @($p.KeyUsage)
    return ($ku.Count -eq 2 -and ($ku -contains 'digitalSignature') -and ($ku -contains 'keyEncipherment') -and
            (Format-KeyUsageText $ku) -match ',' )
}

Check 'every key usage has zh and en text' {
    $bad = @()
    $prev = $script:CertLang
    foreach ($lang in @('zh', 'en')) {
        Set-CertLanguage $lang
        foreach ($def in $script:KeyUsageDefs) {
            $k = 'keyusage.' + $def.Name
            $t = Get-CertText $k
            if ($t -eq $k -or $t -eq '') { $bad += ($lang + ':' + $k) }
        }
    }
    if ($prev) { Set-CertLanguage $prev } else { Set-CertLanguage 'auto' }
    if ($bad.Count -gt 0) { throw ('missing text: ' + ($bad -join ', ')) }
    $true
}

# ------------------------------------------------------------
#  编码规则 (这个项目踩过的坑, 必须由测试守住)
# ------------------------------------------------------------
Write-Host '[10] key types (ECDSA / post-quantum)' -ForegroundColor Cyan

Check 'key type names resolve from common spellings' {
    $ok = @(
        (Resolve-KeyType 'RSA') -eq 'rsa'
        (Resolve-KeyType 'ec') -eq 'ecdsa'
        (Resolve-KeyType 'ECDSA') -eq 'ecdsa'
        (Resolve-KeyType 'ML-DSA') -eq 'mldsa'
        (Resolve-KeyType 'dilithium') -eq 'mldsa'
        (Resolve-KeyType 'sphincsplus') -eq 'slhdsa'
        (Resolve-KeyType 'hybrid') -eq 'composite'
        (Resolve-KeyType '') -eq 'rsa'
    )
    $bad = 0
    try { $null = Resolve-KeyType 'magic' } catch { $bad = 1 }
    return (($ok -notcontains $false) -and $bad -eq 1)
}

Check 'ECDSA curve names and OIDs map both ways' {
    $ok = @(
        (ConvertTo-EcCurveName 'secp384r1') -eq 'P384'
        (ConvertTo-EcCurveName '521') -eq 'P521'
        (ConvertTo-EcCurveName '') -eq 'P256'
        (ConvertFrom-EcCurveToOid 'P256') -eq '1.2.840.10045.3.1.7'
        (ConvertFrom-EcOidToCurve '1.3.132.0.34') -eq 'P384'
        (ConvertFrom-EcOidToCurve '1.3.132.0.35') -eq 'P521'
    )
    return ($ok -notcontains $false)
}

Check 'ECDSA key exports and re-imports its private key' {
    $ki = New-CsrKey -KeyType 'ecdsa' -Curve 'P384'
    try {
        $pem = Export-CsrKeyText $ki 'Pkcs8'
        $back = ConvertFrom-PemPrivateKeyAny $pem
        return ($ki.Label -eq 'ECDSA P-384' -and $ki.KeySize -eq 384 -and
                $back.KeyType -eq 'ecdsa' -and $back.KeySize -eq 384)
    } finally {
        try { $ki.Key.Dispose() } catch { }
    }
}

Check 'ECDSA CSR is signed with the curve key and carries SAN' {
    $ki = New-CsrKey -KeyType 'ecdsa' -Curve 'P256'
    try {
        $req = New-CsrRequest -Fields @{ CN = 'ec.example.com'; O = 'Test' } `
                  -SanEntries @('dns=ec.example.com') -KeyInfo $ki
        $summary = Get-CsrSummaryText $req.Der
        $pos = 0
        $outer = Read-DerElement $req.Der ([ref]$pos)
        return ($outer.Tag -eq 0x30 -and $req.KeyType -eq 'ecdsa' -and
                $summary -match 'CN=ec\.example\.com' -and $summary -match '2\.5\.29\.17')
    } finally {
        try { $ki.Key.Dispose() } catch { }
    }
}

Check 'ECDSA certificate reports its curve back' {
    $ki = New-CsrKey -KeyType 'ecdsa' -Curve 'P384'
    try {
        $dn = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new(
                  [byte[]](New-DistinguishedNameDer @{ CN = 'ec-cert.example.com' }))
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                  $dn, $ki.Key, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $cert = $req.CreateSelfSigned([datetimeoffset]::Now.AddDays(-1), [datetimeoffset]::Now.AddDays(30))
        $info = Get-CertKeyInfo $cert
        $mismatch = $false
        $other = New-CsrKey -KeyType 'ecdsa' -Curve 'P256'
        try { $mismatch = -not (Test-KeyInfoMatchesCert -Cert $cert -KeyInfo $other) } finally { $other.Key.Dispose() }
        return ($info.KeyType -eq 'ecdsa' -and $info.Curve -eq 'P384' -and
                (Test-KeyInfoMatchesCert -Cert $cert -KeyInfo $ki) -and $mismatch)
    } finally {
        try { $ki.Key.Dispose() } catch { }
    }
}

Check 'post-quantum types report platform support honestly' {
    # .NET Framework (PS 5.1) 上这些类型根本不存在; .NET 10+ 才有。
    $hasMlDsa = Test-KeyTypeSupported 'mldsa'
    if (-not $hasMlDsa) {
        $threw = $false
        try { $null = New-CsrKey -KeyType 'mldsa' } catch { $threw = $true }
        # 类型不存在时也必须给出可读提示, 不能抛 NullReference 之类的怪错
        return $threw
    }
    $ki = New-CsrKey -KeyType 'mldsa' -PqcAlgorithm 'ML-DSA-65'
    try {
        $req = New-CsrRequest -Fields @{ CN = 'pq.example.com' } -KeyInfo $ki
        $pem = Export-CsrKeyText $ki 'Pkcs8'
        $back = ConvertFrom-PemPrivateKeyAny $pem
        return ($ki.Label -eq 'ML-DSA-65' -and $req.KeyType -eq 'mldsa' -and
                $req.Der.Length -gt 1000 -and $back.KeyType -eq 'mldsa')
    } finally {
        try { $ki.Key.Dispose() } catch { }
    }
}

Write-Host '[11] file encodings' -ForegroundColor Cyan

Check 'every .ps1 is UTF-8 with BOM' {
    $bad = @()
    foreach ($f in @(Get-ChildItem -Path $root -Filter *.ps1 -Recurse -File)) {
        $b = [System.IO.File]::ReadAllBytes($f.FullName)
        $hasBom = ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)
        if (-not $hasBom) { $bad += $f.Name }
    }
    if ($bad.Count -gt 0) { throw ('missing BOM (PS 5.1 will read them as ANSI): ' + ($bad -join ', ')) }
    $true
}

Check 'every .bat is ASCII without BOM' {
    $bad = @()
    foreach ($f in @(Get-ChildItem -Path $root -Filter *.bat -Recurse -File)) {
        $b = [System.IO.File]::ReadAllBytes($f.FullName)
        if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { $bad += ($f.Name + ':BOM'); continue }
        foreach ($x in $b) { if ($x -gt 127) { $bad += ($f.Name + ':non-ASCII'); break } }
    }
    if ($bad.Count -gt 0) { throw ('cmd.exe will choke on: ' + ($bad -join ', ')) }
    $true
}

Check '.sh uses LF line endings' {
    $bad = @()
    foreach ($f in @(Get-ChildItem -Path $root -Filter *.sh -Recurse -File)) {
        $b = [System.IO.File]::ReadAllBytes($f.FullName)
        for ($i = 0; $i -lt $b.Length - 1; $i++) {
            if ($b[$i] -eq 0x0D -and $b[$i + 1] -eq 0x0A) { $bad += $f.Name; break }
        }
    }
    if ($bad.Count -gt 0) { throw ('CRLF breaks the shebang: ' + ($bad -join ', ')) }
    $true
}

# ------------------------------------------------------------
Write-Host ''
Write-Host ("RESULT: {0} passed, {1} failed" -f $script:Pass, $script:Fail) -ForegroundColor $(if ($script:Fail -eq 0) { 'Green' } else { 'Red' })
if ($script:Fail -gt 0) {
    Write-Host ''
    foreach ($f in $script:Failures) { Write-Host ('  - ' + $f) -ForegroundColor Red }
}

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue

if ($script:Fail -gt 0) { exit 1 } else { exit 0 }
