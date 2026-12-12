#Requires -Version 5.1
<#
    tests\clitest.ps1  —  csrtool.ps1 端到端测试

    用法:
        pwsh -NoProfile -File .\tests\clitest.ps1
        pwsh -NoProfile -File .\tests\clitest.ps1 -Exe powershell.exe
        powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\clitest.ps1 -Exe powershell.exe

    会分别在 PS 5.1 与 PS 7 下各跑一遍 CLI (如果两者都存在)。
#>

param(
    [string]$Exe = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'CertHelper.ps1')

$script:Pass = 0
$script:Fail = 0
$script:Failures = @()

function Write-CiAnnotation {
    param([string]$Text)
    if ($env:GITHUB_ACTIONS -ne 'true') { return }
    $oneLine = ($Text -replace "[\r\n]+", ' ')
    Write-Host ("::error file=tests/clitest.ps1::" + $oneLine)
}

function Check {
    param([string]$Name, [scriptblock]$Body)
    try {
        $r = & $Body
        if ($r -eq $false) { throw 'returned false' }
        $script:Pass++
        Write-Host ('  PASS  ' + $Name) -ForegroundColor Green
    } catch {
        $script:Fail++
        $detail = $Name + ' [' + $_.Exception.GetType().Name + '] -> ' + $_.Exception.Message
        $script:Failures += $detail
        Write-Host ('  FAIL  ' + $detail) -ForegroundColor Red
        Write-CiAnnotation $detail
    }
}

# ---- 准备材料: 一把私钥 + 一张与之匹配的自签证书 ----
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('certtool_cli_' + [guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($tmp)

$parms = New-RsaKeyPair 2048
$keyFile = Join-Path $tmp 'issued-key.pem'
Write-TextFileNoBom $keyFile (ConvertTo-PemPrivateKey $parms 'Pkcs1')

$rsa = [System.Security.Cryptography.RSA]::Create()
$rsa.ImportParameters($parms)
try {
    $dnDer = New-DistinguishedNameDer @{ CN = 'cli.example.com'; O = 'Test Org'; C = 'CN' }
    $name = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new([byte[]]$dnDer)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        $name, $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $cert = $req.CreateSelfSigned([datetime]::UtcNow.AddDays(-1), [datetime]::UtcNow.AddDays(30))
} finally { try { $rsa.Dispose() } catch { } }
$pub = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cert.RawData)
$certFile = Join-Path $tmp 'issued.cer'
Write-TextFileNoBom $certFile (ConvertTo-PemCertificate $pub)

# ---- 续期材料: 一张带 SAN + EKU 的"已签发证书" ----
$rsa2 = [System.Security.Cryptography.RSA]::Create(2048)
try {
    $dnDer2 = New-DistinguishedNameDer @{ CN = 'renew.cli.example.com'; O = 'Renew Org'; C = 'CN' }
    $name2 = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new([byte[]]$dnDer2)
    $req2 = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        $name2, $rsa2,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $req2.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
        '2.5.29.17', [byte[]](New-SanExtensionDer -Entries @('dns=renew.cli.example.com', 'ipaddress=10.9.8.7')), $false))
    $req2.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
        '2.5.29.37', [byte[]](New-EkuExtensionDer -Oids @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2')), $false))
    # 密钥用法: 续期时应当原样带过去
    $req2.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new(
        '2.5.29.15', [byte[]](New-KeyUsageExtensionDer -Usages @('digitalSignature', 'keyEncipherment')), $true))
    $cert2 = $req2.CreateSelfSigned([datetime]::UtcNow.AddDays(-10), [datetime]::UtcNow.AddDays(60))
} finally { try { $rsa2.Dispose() } catch { } }
$pub2 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cert2.RawData)
$renewCertFile = Join-Path $tmp 'renew-source.cer'
Write-TextFileNoBom $renewCertFile (ConvertTo-PemCertificate $pub2)

function Get-CsrSummaryFromFile {
    param([string]$Path)
    $block = @(Get-PemBlocks (Get-FileText $Path))[0]
    return (Get-CsrSummaryText ([Convert]::FromBase64String($block.Base64)))
}

$cli = Join-Path $root 'csrtool.ps1'

function Invoke-Cli {
    param([string[]]$Arguments)
    $out = & $Exe -NoProfile -ExecutionPolicy Bypass -File $cli @Arguments 2>&1 | Out-String
    return [PSCustomObject]@{ Output = $out; Code = $LASTEXITCODE }
}

$targets = @()
if ($Exe -ne '') {
    $resolved = Get-Command $Exe -ErrorAction SilentlyContinue
    if (-not $resolved) { throw "not found: $Exe" }
    $targets += @{ Name = $Exe; Path = $resolved.Source -or $resolved.Name }
} else {
    foreach ($cand in @('powershell.exe', 'pwsh')) {
        $c = Get-Command $cand -ErrorAction SilentlyContinue
        if ($c) { $targets += @{ Name = $cand; Path = $c.Source } }
    }
    # 当前进程若都不是, 补一个
    if ($targets.Count -eq 0) { $targets += @{ Name = 'pwsh(cmdlet)'; Path = '' } }
}

foreach ($target in $targets) {
    $Exe = $target.Path
    if ($Exe -eq '') { continue }

    Write-Host ''
    Write-Host ('=== csrtool.ps1 under ' + $target.Name + ' ===') -ForegroundColor Cyan

    Check 'help exits 0 and prints usage' {
        $r = Invoke-Cli @('--help')
        return ($r.Code -eq 0 -and $r.Output -match 'new-csr' -and $r.Output -match 'merge-pfx')
    }

    Check 'version exits 0' {
        $r = Invoke-Cli @('-Version')
        return ($r.Code -eq 0 -and $r.Output -match '\d+\.\d+\.\d+')
    }

    Check 'new-csr writes CSR and key' {
        $csr = Join-Path $tmp ("csr_" + $target.Name + ".csr")
        $key = Join-Path $tmp ("csr_" + $target.Name + ".key")
        $r = Invoke-Cli @('new-csr', '-CN', 'nas.example.com', '-O', 'Test',
                          '-San', 'dns=nas.example.com,ipaddress=10.0.0.5',
                          '-Eku', '1.3.6.1.5.5.7.3.2,1.3.6.1.5.5.7.3.1',
                          '-KeyOut', $key, '-Out', $csr, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        if (-not (Test-Path -LiteralPath $csr)) { throw 'csr missing' }
        if (-not (Test-Path -LiteralPath $key)) { throw 'key missing' }

        $text = Get-FileText $csr
        if ($text -notmatch 'BEGIN CERTIFICATE REQUEST') { throw 'csr is not PEM' }
        $blocks = @(Get-PemBlocks $text)
        return ($blocks.Count -eq 1)
    }

    Check 'new-csr rejects missing CN' {
        $r = Invoke-Cli @('new-csr', '-Out', (Join-Path $tmp 'nope.csr'))
        return ($r.Code -ne 0)
    }

    Check 'new-csr refuses to overwrite without -Force' {
        $csr = Join-Path $tmp 'exists.csr'
        Write-TextFileNoBom $csr 'x'
        $key = Join-Path $tmp 'exists.key'
        $r = Invoke-Cli @('new-csr', '-CN', 'x.example.com', '-KeyOut', $key, '-Out', $csr)
        return ($r.Code -ne 0)
    }

    Check 'info shows certificate fields' {
        $r = Invoke-Cli @('info', '-Cert', $certFile)
        return ($r.Code -eq 0 -and $r.Output -match 'cli\.example\.com')
    }

    Check 'verify reports a match' {
        $r = Invoke-Cli @('verify', '-Cert', $certFile, '-Key', $keyFile)
        return ($r.Code -eq 0)
    }

    Check 'verify detects a mismatch' {
        $otherKey = Join-Path $tmp 'other.key'
        Write-TextFileNoBom $otherKey (ConvertTo-PemPrivateKey (New-RsaKeyPair 2048) 'Pkcs1')
        $r = Invoke-Cli @('verify', '-Cert', $certFile, '-Key', $otherKey)
        return ($r.Code -ne 0)
    }

    Check 'merge-pfx then split-pfx round-trip' {
        $pfx = Join-Path $tmp ("cli_" + $target.Name + ".pfx")
        $r1 = Invoke-Cli @('merge-pfx', '-Cert', $certFile, '-Key', $keyFile, '-Out', $pfx, '-Password', 'test123', '-Force')
        if ($r1.Code -ne 0) { throw ('merge exit=' + $r1.Code + ' ' + $r1.Output) }
        if (-not (Test-Path -LiteralPath $pfx)) { throw 'pfx missing' }

        $prefix = Join-Path $tmp ("split_" + $target.Name)
        $r2 = Invoke-Cli @('split-pfx', '-In', $pfx, '-Password', 'test123', '-Out', $prefix, '-Der', '-Force')
        if ($r2.Code -ne 0) { throw ('split exit=' + $r2.Code + ' ' + $r2.Output) }

        $certOut = $prefix + '-cert.pem'
        $keyOut = $prefix + '-key.pem'
        if (-not (Test-Path -LiteralPath $certOut)) { throw 'cert output missing' }
        if (-not (Test-Path -LiteralPath $keyOut)) { throw 'key output missing' }

        $back = ConvertFrom-PemPrivateKey (Get-FileText $keyOut)
        return (Test-BytesEqual $back.Modulus $parms.Modulus)
    }

    Check 'merge-pem writes a combined bundle' {
        $pem = Join-Path $tmp ("bundle_" + $target.Name + ".pem")
        $r = Invoke-Cli @('merge-pem', '-Cert', $certFile, '-Key', $keyFile, '-Out', $pem, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        $blocks = @(Get-PemBlocks (Get-FileText $pem))
        return ($blocks.Count -eq 2)
    }

    Check 'export-key writes a matching key' {
        $out = Join-Path $tmp ("exp_" + $target.Name + ".pem")
        $r = Invoke-Cli @('export-key', '-Cert', $certFile, '-Key', $keyFile, '-Out', $out, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        $back = ConvertFrom-PemPrivateKey (Get-FileText $out)
        return (Test-BytesEqual $back.Modulus $parms.Modulus)
    }

    Check 'renew carries subject, SAN and EKU forward' {
        $csr = Join-Path $tmp ('renew_' + $target.Name + '.csr')
        $key = Join-Path $tmp ('renew_' + $target.Name + '.key')
        $r = Invoke-Cli @('renew', '-Cert', $renewCertFile, '-Out', $csr, '-KeyOut', $key, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        if (-not (Test-Path -LiteralPath $csr)) { throw 'csr missing' }
        if (-not (Test-Path -LiteralPath $key)) { throw 'key missing' }
        $s = Get-CsrSummaryFromFile $csr
        return ($s -match 'renew\.cli\.example\.com' -and
                $s -match '2\.5\.29\.17' -and
                $s -match '2\.5\.29\.37' -and
                $r.Output -match '10\.9\.8\.7')
    }

    Check 'new-csr writes the key usage extension' {
        $csr = Join-Path $tmp ('ku_' + $target.Name + '.csr')
        $key = Join-Path $tmp ('ku_' + $target.Name + '.key')
        $r = Invoke-Cli @('new-csr', '-CN', 'ku.example.com', '-KeyUsage', 'digitalSignature,keyEncipherment',
                          '-KeyOut', $key, '-Out', $csr, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        $s = Get-CsrSummaryFromFile $csr
        return ($s -match '2\.5\.29\.15')
    }

    Check 'new-csr rejects an unknown key usage' {
        $csr = Join-Path $tmp ('kubad_' + $target.Name + '.csr')
        $key = Join-Path $tmp ('kubad_' + $target.Name + '.key')
        $r = Invoke-Cli @('new-csr', '-CN', 'ku.example.com', '-KeyUsage', 'signEverything',
                          '-KeyOut', $key, '-Out', $csr, '-Force')
        return ($r.Code -ne 0 -and $r.Output -match '(?i)key usage|密钥用法')
    }

    Check 'renew reuses the key usage from the certificate' {
        $csr = Join-Path $tmp ('renewku_' + $target.Name + '.csr')
        $key = Join-Path $tmp ('renewku_' + $target.Name + '.key')
        $r = Invoke-Cli @('renew', '-Cert', $renewCertFile, '-Out', $csr, '-KeyOut', $key, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        $s = Get-CsrSummaryFromFile $csr
        return ($s -match '2\.5\.29\.15')
    }

    Check 'renew -KeyUsage none drops the extension' {
        $csr = Join-Path $tmp ('renewkn_' + $target.Name + '.csr')
        $key = Join-Path $tmp ('renewkn_' + $target.Name + '.key')
        $r = Invoke-Cli @('renew', '-Cert', $renewCertFile, '-KeyUsage', 'none',
                          '-Out', $csr, '-KeyOut', $key, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        $s = Get-CsrSummaryFromFile $csr
        return ($s -notmatch '2\.5\.29\.15' -and $s -match '2\.5\.29\.17')
    }

    # certreq 只在 Windows 存在: 跨平台代码必须走 Test-CertReqUsable,
    # 直接调用 Test-CertReqAvailable 在 Linux 上会炸(2.3.0 的 CI 就是栽在这)。
    Check 'certreq availability is probed portably' {
        $v = Test-CertReqUsable
        return ($null -ne $v -and $v -is [bool])
    }

    # certreq 的 INF 写不了 2.5.29.15: 无论有没有 certreq, 都要自动走 .NET 并把私钥落盘
    Check 'new-csr switches to the .NET backend for key usage' {
        $csr = Join-Path $tmp ('kuauto_' + $target.Name + '.csr')
        $r = Invoke-Cli @('new-csr', '-CN', 'kuauto.example.com', '-KeyUsage', 'digitalSignature',
                          '-Out', $csr, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        $keyAuto = [System.IO.Path]::ChangeExtension($csr, '.key')
        $s = Get-CsrSummaryFromFile $csr
        return ($s -match '2\.5\.29\.15' -and (Test-Path -LiteralPath $keyAuto))
    }

    Check 'renew -CN overrides only the common name' {
        $csr = Join-Path $tmp ('renewcn_' + $target.Name + '.csr')
        $key = Join-Path $tmp ('renewcn_' + $target.Name + '.key')
        $r = Invoke-Cli @('renew', '-Cert', $renewCertFile, '-CN', 'new.renew.example.com',
                          '-Out', $csr, '-KeyOut', $key, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        $s = Get-CsrSummaryFromFile $csr
        return ($s -match 'new\.renew\.example\.com' -and $s -match '2\.5\.29\.17')
    }

    Check 'renew rejects a missing certificate' {
        $r = Invoke-Cli @('renew', '-Out', (Join-Path $tmp 'nope-renew.csr'), '-Force')
        return ($r.Code -ne 0)
    }

    Check 'renew-batch renews a whole folder' {
        $batchSrc = Join-Path $tmp ('batchsrc_' + $target.Name)
        [void][System.IO.Directory]::CreateDirectory($batchSrc)
        Copy-Item -LiteralPath $renewCertFile -Destination (Join-Path $batchSrc 'one.cer')
        Copy-Item -LiteralPath $certFile -Destination (Join-Path $batchSrc 'two.cer')
        Write-TextFileNoBom (Join-Path $batchSrc 'broken.cer') "-----BEGIN CERTIFICATE-----`r`nAAAA`r`n-----END CERTIFICATE-----`r`n"
        $batchOut = Join-Path $tmp ('batchout_' + $target.Name)
        $r = Invoke-Cli @('renew-batch', '-Path', $batchSrc, '-Out', $batchOut, '-Force')
        if ($r.Code -ne 0) { throw ('exit=' + $r.Code + ' ' + $r.Output) }
        $csrs = @(Get-ChildItem -LiteralPath $batchOut -Filter '*.csr')
        $keys = @(Get-ChildItem -LiteralPath $batchOut -Filter '*.key')
        $report = Join-Path $batchOut 'renew-report.csv'
        # 一个坏证书不该让另外两个白跑
        return ($csrs.Count -eq 2 -and $keys.Count -eq 2 -and (Test-Path -LiteralPath $report) -and
                $r.Output -match 'renew\.cli\.example\.com')
    }

    Check 'renew-batch -DryRun writes nothing' {
        $batchSrc = Join-Path $tmp ('batchdry_' + $target.Name)
        [void][System.IO.Directory]::CreateDirectory($batchSrc)
        Copy-Item -LiteralPath $renewCertFile -Destination (Join-Path $batchSrc 'one.cer')
        $batchOut = Join-Path $tmp ('batchdryout_' + $target.Name)
        $r = Invoke-Cli @('renew-batch', '-Path', $batchSrc, '-Out', $batchOut, '-DryRun')
        # 目录都不能建, 计划行里要有 CN 派生的文件名, 汇总要报"计划"而不是"完成"
        return ($r.Code -eq 0 -and -not (Test-Path -LiteralPath $batchOut) -and
                $r.Output -match 'renew\.cli\.example\.com\.csr' -and
                $r.Output -match '(?i)would renew|待续期')
    }

    Check 'renew-batch reports an empty folder clearly' {
        $emptyDir = Join-Path $tmp ('batchempty_' + $target.Name)
        [void][System.IO.Directory]::CreateDirectory($emptyDir)
        $r = Invoke-Cli @('renew-batch', '-Path', $emptyDir)
        return ($r.Code -ne 0 -and $r.Output.Length -gt 0)
    }

    Check 'renew-batch warns that PFX files need a password' {
        $pwdDir = Join-Path $tmp ('batchpwd_' + $target.Name)
        [void][System.IO.Directory]::CreateDirectory($pwdDir)
        $locked = Join-Path $pwdDir 'locked.pfx'
        [void](Invoke-Cli @('merge-pfx', '-Cert', $certFile, '-Key', $keyFile, '-Out', $locked, '-Password', 'test123', '-Force'))
        if (-not (Test-Path -LiteralPath $locked)) { throw 'pfx fixture missing' }
        # 没给密码的 PFX 必然失败, 但必须先提示"是密码问题", 而不是让用户以为文件坏了
        $r = Invoke-Cli @('renew-batch', '-Path', $pwdDir, '-Out', (Join-Path $pwdDir 'out'), '-DryRun')
        return ($r.Output -match '(?i)password|密码')
    }

    Check 'new-csr makes an ECDSA request and key' {
        $csr = Join-Path $tmp 'ec.csr'
        $key = Join-Path $tmp 'ec-key.pem'
        $r = Invoke-Cli @('new-csr', '-CN', 'ec.cli.example.com', '-KeyType', 'ecdsa', '-Curve', 'P384',
                          '-Out', $csr, '-KeyOut', $key, '-Force')
        if ($r.Code -ne 0 -or -not (Test-Path $csr) -or -not (Test-Path $key)) { return $false }
        $keyText = [System.IO.File]::ReadAllText($key)
        # ECDSA 私钥不能是 RSA PRIVATE KEY; CSR 也要能解析出主题
        if ($keyText -match 'RSA PRIVATE KEY') { return $false }
        $summary = Get-CsrSummaryFromFile $csr
        return ($summary -match 'CN=ec\.cli\.example\.com')
    }

    Check 'new-csr accepts an ECDSA alias for -KeyType' {
        $csr = Join-Path $tmp 'ec2.csr'
        $r = Invoke-Cli @('new-csr', '-CN', 'ec2.cli.example.com', '-KeyType', 'ECC', '-Curve', 'P256', '-Out', $csr, '-Force')
        # 没给 -KeyOut 时非 RSA 类型必须自己派生私钥名, 否则文件就丢了
        $derived = [System.IO.Path]::ChangeExtension($csr, '.key')
        return ($r.Code -eq 0 -and (Test-Path $csr) -and (Test-Path $derived))
    }

    Check 'usages that need RSA are rejected for ECDSA' {
        $mix = Join-Path $tmp 'ekumix.csr'
        $r1 = Invoke-Cli @('new-csr', '-CN', 'ekumix.example.com', '-KeyType', 'ecdsa', '-Eku', '1.3.6.1.4.1.311.20.2.2', '-Out', $mix, '-Force')
        $r2 = Invoke-Cli @('new-csr', '-CN', 'ekumix.example.com', '-KeyType', 'ecdsa', '-KeyUsage', 'keyEncipherment', '-Out', $mix, '-Force')
        $r3 = Invoke-Cli @('new-csr', '-CN', 'ekuok.example.com', '-KeyType', 'ecdsa', '-Eku', '1.3.6.1.5.5.7.3.1', '-Out', $mix, '-Force')
        return (($r1.Code -ne 0) -and ($r1.Output -match '(?i)cannot be used|不能配合') -and
                ($r2.Code -ne 0) -and ($r2.Output -match '(?i)cannot be used|不能配合') -and
                ($r3.Code -eq 0) -and (Test-Path $mix))
    }

    Check 'new-csr explains when a post-quantum type is unavailable' {
        # 两种运行时都可能跑这个用例: 支持 ML-DSA 的 (PS7.6+) 应该出文件;
        # 不支持的 (PS 5.1) 必须给出"不可用"的说明, 而不是原始异常。
        $pq = Join-Path $tmp 'pq.csr'
        $r = Invoke-Cli @('new-csr', '-CN', 'pq.cli.example.com', '-KeyType', 'mldsa', '-Out', $pq, '-Force')
        if ($r.Code -eq 0) { return (Test-Path $pq) }
        return ($r.Output -match '(?i)not available|not supported|不受支持|无法|不支持')
    }
    Check 'english mode renders english text' {
        $r = Invoke-Cli @('-Language', 'en', 'info', '-Cert', $certFile)
        return ($r.Code -eq 0 -and $r.Output -match 'Subject')
    }

    Check 'unknown command exits non-zero' {
        $r = Invoke-Cli @('frobnicate')
        return ($r.Code -ne 0)
    }
}

Write-Host ''
Write-Host ('RESULT: {0} passed, {1} failed' -f $script:Pass, $script:Fail) -ForegroundColor $(if ($script:Fail -eq 0) { 'Green' } else { 'Red' })
if ($script:Fail -gt 0) {
    Write-Host ''
    foreach ($f in $script:Failures) { Write-Host ('  - ' + $f) -ForegroundColor Red }
}

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
if ($script:Fail -gt 0) { exit 1 } else { exit 0 }
