<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) toplu tarama araci - USOM TR-26-1727.

.DESCRIPTION
  Her sunucuda (WinRM / Invoke-Command ile, ya da -Yerel ile bu makinede) sunlari toplar:
    - Isletim sistemi ve build -> o platform icin gereken 8 Aralik 2026 .NET KB'si
    - .NET Framework 4.x surumu (Release anahtari), 3.5 kurulu mu
    - Gereken KB kurulu mu (Win32_QuickFixEngineering + Windows Update gecmisi)
    - Yeniden baslatma bekleniyor mu (yama kurulup reboot edilmediyse koruma yok)
    - IIS (W3SVC) var mi / calisiyor mu, ASP.NET 4.x kurulu mu
    - Site ve baglantilar (http/https, port, host adi)
    - web.config'te targetFramework'u olmayan ya da 4.6.2'den dusuk uygulamalar (istismar kosulu)
    - Guvenlik duvarinda 80/443'u "Any" kaynaktan acan etkin kurallar (internete acik olma ipucu)
    - (istege bagli -LogTara) IIS gunluklerinde istismar izleri:
        %E2%80%9D, %E2%80%A8, (X(, /.../, WinSxS

  Sonuc: ekranda renkli ozet + CSV (+ ayrinti icin JSON).

.EXAMPLE
  # sunucular.txt: her satira bir sunucu adi / IP
  .\NemesIIS-Tarama.ps1 -ListeDosyasi .\sunucular.txt -Credential (Get-Credential)

.EXAMPLE
  .\NemesIIS-Tarama.ps1 -Sunucu SRV-WEB01,SRV-APP01 -LogTara -LogGun 14

.EXAMPLE
  # WinRM yoksa: betigi sunucuya kopyalayip yonetici PowerShell'de
  .\NemesIIS-Tarama.ps1 -Yerel -LogTara

.NOTES
  PowerShell 3.0+ uyumlu. Uzak makinede yerel yonetici yetkisi gerekir.
  KB eslesmesi yalnizca 8 Aralik 2026 paketlerine bakar; daha yeni bir .NET toplu guncellemesi
  bunlarin yerini aldiysa KB "yok" gorunebilir -> o durumda System.Web.dll surumunu
  MSRC sayfasindaki duzeltilmis build ile karsilastirin.
#>
[CmdletBinding()]
param(
    [string[]]$Sunucu,
    [string]$ListeDosyasi,
    [switch]$Yerel,
    [System.Management.Automation.PSCredential]$Credential,
    [switch]$LogTara,
    [int]$LogGun = 7,
    [string]$CiktiKlasoru = (Join-Path $PSScriptRoot 'sonuc'),
    [int]$EsZamanli = 16,
    [int]$SunucuZamanAsimiSn = 300
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Uzak makinede calisacak toplayici. Disaridaki hicbir seye bagli olmamali.
# ---------------------------------------------------------------------------
$Toplayici = {
    param([bool]$LogTara, [int]$LogGun)
    $ErrorActionPreference = 'SilentlyContinue'

    $r = [ordered]@{}
    $r.Sunucu = $env:COMPUTERNAME
    $r.Hata = ''

    # --- Isletim sistemi ---
    $os = Get-WmiObject Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$os.BuildNumber
    $r.IsletimSistemi = $os.Caption
    $r.Build = "$build.$($cv.UBR)"
    $r.DisplayVersion = $(if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId })
    $r.SonAcilis = $os.ConvertToDateTime($os.LastBootUpTime).ToString('yyyy-MM-dd HH:mm')

    # --- .NET Framework ---
    $ndp4 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    $rel = 0
    if ($ndp4 -and $ndp4.Release) { $rel = [int]$ndp4.Release }
    $net4 = 'yok'
    if     ($rel -ge 533320) { $net4 = '4.8.1' }
    elseif ($rel -ge 528040) { $net4 = '4.8' }
    elseif ($rel -ge 461808) { $net4 = '4.7.2' }
    elseif ($rel -ge 461308) { $net4 = '4.7.1' }
    elseif ($rel -ge 460798) { $net4 = '4.7' }
    elseif ($rel -ge 394802) { $net4 = '4.6.2' }
    elseif ($rel -gt 0)      { $net4 = "eski($rel)" }
    $r.NetFramework4 = $net4
    $n35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5'
    $r.NetFramework35 = [bool]($n35 -and $n35.Install -eq 1)

    $sw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
    $r.SystemWebSurum = ''
    if (Test-Path $sw) { $r.SystemWebSurum = (Get-Item $sw).VersionInfo.FileVersion }

    # --- Gereken KB (USOM TR-26-1727 tablosu) ---
    $kb = @()
    $platform = ''
    switch ($build) {
        14393 { $platform = 'WS2016 / Win10 1607'
                # 2016'da 3.5 ve kutudan gelen 4.6.2-4.7.2 duzeltmesi isletim sisteminin toplu guncellemesindedir (KB5134786);
                # 4.8 kuruluysa ona ek olarak KB5137295 gerekir.
                if ($net4 -eq '4.8') { $kb = @('KB5137295','KB5134786') } else { $kb = @('KB5134786') } }
        17763 { $platform = 'WS2019 / Win10 1809'
                if ($net4 -eq '4.8') { $kb = @('KB5137289') } else { $kb = @('KB5137290') } }
        20348 { $platform = 'WS2022'
                if ($net4 -eq '4.8.1') { $kb = @('KB5137284') } else { $kb = @('KB5137287') } }
        { $_ -eq 19044 -or $_ -eq 19045 } { $platform = 'Win10 21H2/22H2'
                if ($net4 -eq '4.8.1') { $kb = @('KB5137285') } else { $kb = @('KB5137288') } }
        22631 { $platform = 'Win11 23H2'; $kb = @('KB5137286') }
        { $_ -eq 26100 -or $_ -eq 26200 } { $platform = 'WS2025 / Win11 24H2-25H2'; $kb = @('KB5137282') }
    }
    if (-not $platform) {
        if ($build -ge 28000) { $platform = "Win11 26H1/26H2 ($build)"; $kb = @('KB5137297','KB5138063','KB5137299') }
        else { $platform = "LISTEDE YOK ($build)" }
    }
    $r.Platform = $platform
    $r.GerekenKB = ($kb -join ',')

    $kurulu = @{}
    Get-WmiObject Win32_QuickFixEngineering | ForEach-Object { if ($_.HotFixID) { $kurulu[$_.HotFixID.ToUpper()] = $true } }
    try {
        $us = New-Object -ComObject Microsoft.Update.Session
        $se = $us.CreateUpdateSearcher()
        $n = $se.GetTotalHistoryCount()
        if ($n -gt 0) {
            $se.QueryHistory(0, [Math]::Min($n, 300)) | ForEach-Object {
                if ($_.ResultCode -eq 2 -or $_.ResultCode -eq 3) {
                    foreach ($m in [regex]::Matches([string]$_.Title, 'KB\d{6,8}')) { $kurulu[$m.Value.ToUpper()] = $true }
                }
            }
        }
    } catch { }
    # 26H1/26H2 satiri surume gore tek KB ister (hangisi oldugunu bilmiyoruz) -> biri yeter; digerlerinde hepsi gerekir
    $hepsiGerekli = ($build -lt 28000)
    $bulunan = @($kb | Where-Object { $kurulu.ContainsKey($_) })
    $eksik = @($kb | Where-Object { -not $kurulu.ContainsKey($_) })
    if ($kb.Count -eq 0) { $r.KBKurulu = 'bilinmiyor' }
    elseif ($bulunan.Count -eq 0) { $r.KBKurulu = 'HAYIR' }
    elseif (-not $hepsiGerekli -or $eksik.Count -eq 0) { $r.KBKurulu = 'EVET (' + ($bulunan -join ',') + ')'; $eksik = @() }
    else { $r.KBKurulu = 'KISMEN (eksik: ' + ($eksik -join ',') + ')' }

    # --- Dosya surumleri (MSRC duzeltilmis derlemeleri) ---
    # 4.x: 4.8 -> 4.8.4813, 4.8.1 -> 4.8.9366 (26H2: 4.8.10011), 4.7.x -> 4.7.4152
    $r.SystemWebDuzeltilmis = 'bilinmiyor'
    $swv = $null
    if ($r.SystemWebSurum -match '^(\d+\.\d+\.\d+)') { try { $swv = [version]$Matches[1] } catch { } }
    if ($swv) {
        $esik = $null
        if ($swv.Major -eq 4 -and $swv.Minor -eq 8 -and $swv.Build -ge 9000) {
            $esik = $(if ($build -ge 28000 -and $swv.Build -ge 10000) { [version]'4.8.10011' } else { [version]'4.8.9366' })
        }
        elseif ($swv.Major -eq 4 -and $swv.Minor -eq 8) { $esik = [version]'4.8.4813' }
        elseif ($swv.Major -eq 4 -and $swv.Minor -eq 7) { $esik = [version]'4.7.4152' }
        if ($esik) {
            if ($swv -ge $esik) { $r.SystemWebDuzeltilmis = "EVET (>= $esik)" } else { $r.SystemWebDuzeltilmis = "HAYIR (< $esik)" }
        }
    }
    # 3.5 (CLR 2.0): 2016 -> 2.0.50727.8990, 2019 -> 2.0.50727.9077, digerleri -> 2.0.50727.9192
    $r.SystemWeb35Surum = ''
    $r.SystemWeb35Duzeltilmis = $(if ($r.NetFramework35) { 'bilinmiyor' } else { '3.5 kurulu degil' })
    $sw2 = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v2.0.50727\System.Web.dll'
    if ($r.NetFramework35 -and (Test-Path $sw2)) {
        $r.SystemWeb35Surum = (Get-Item $sw2).VersionInfo.FileVersion
        if ($r.SystemWeb35Surum -match '^(\d+\.\d+\.\d+\.\d+)') {
            $v2 = [version]$Matches[1]
            $esik2 = [version]'2.0.50727.9192'
            if ($build -eq 14393) { $esik2 = [version]'2.0.50727.8990' } elseif ($build -eq 17763) { $esik2 = [version]'2.0.50727.9077' }
            if ($v2 -ge $esik2) { $r.SystemWeb35Duzeltilmis = "EVET (>= $esik2)" } else { $r.SystemWeb35Duzeltilmis = "HAYIR (< $esik2)" }
        }
    }
    # Dosyalar duzeltilmis mi: 4.x duzeltilmis (ya da 4.x yok) VE 3.5 duzeltilmis (ya da 3.5 yok)
    $dosya4 = ($r.SystemWebDuzeltilmis -like 'EVET*') -or ($net4 -eq 'yok')
    $dosya35 = ($r.SystemWeb35Duzeltilmis -like 'EVET*') -or (-not $r.NetFramework35)
    $dosyaEski = ($r.SystemWebDuzeltilmis -like 'HAYIR*') -or ($r.SystemWeb35Duzeltilmis -like 'HAYIR*')
    $r.DosyalarDuzeltilmis = $(if ($dosya4 -and $dosya35) { 'EVET' } elseif ($dosyaEski) { 'HAYIR' } else { 'bilinmiyor' })

    # KB listede gorunmese de dosyalar duzeltilmisse (yerine gecen daha yeni guncelleme) yamali say
    if ($r.DosyalarDuzeltilmis -eq 'EVET' -and $r.KBKurulu -notlike 'EVET*') { $r.KBKurulu = 'EVET (dosya surumu)'; $eksik = @() }
    $r.EksikKB = ($eksik -join ',')

    # --- Bekleyen yeniden baslatma ---
    $rb = $false; $rbNeden = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $rb = $true; $rbNeden += 'CBS (bilesen bakimi)' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $rb = $true; $rbNeden += 'Windows Update' }
    $r.RebootBekliyor = $rb
    $r.RebootNedeni = ($rbNeden -join ', ')

    # --- IIS ---
    $w3 = Get-Service W3SVC
    $r.IIS = $(if ($w3) { [string]$w3.Status } else { 'yok' })
    $aspnet = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components'
    $r.AspNet45 = [bool]($aspnet -and ($aspnet.ASPNET45 -eq 1 -or $aspnet.NetFxExtensibility45 -eq 1))

    $siteler = @(); $baglantilar = @(); $riskliConfig = @(); $logKlasorleri = @()
    if ($w3) {
        $appcmd = Join-Path $env:WINDIR 'System32\inetsrv\appcmd.exe'
        $apphost = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
        if (Test-Path $apphost) {
            [xml]$ah = Get-Content $apphost -Raw
            $logVarsayilan = [string]$ah.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
            if (-not $logVarsayilan) { $logVarsayilan = '%SystemDrive%\inetpub\logs\LogFiles' }
            foreach ($s in @($ah.configuration.'system.applicationHost'.sites.site)) {
                $siteler += [string]$s.name
                foreach ($b in @($s.bindings.binding)) {
                    if ($b.protocol -like 'http*') { $baglantilar += ('{0}:{1}' -f $b.protocol, $b.bindingInformation) }
                }
                $ld = [string]$s.logFile.directory
                if (-not $ld) { $ld = $logVarsayilan }
                $logKlasorleri += (Join-Path ([Environment]::ExpandEnvironmentVariables($ld)) ("W3SVC" + $s.id))
                foreach ($app in @($s.application)) {
                    foreach ($vd in @($app.virtualDirectory)) {
                        if ($vd.path -ne '/') { continue }
                        $fiz = [Environment]::ExpandEnvironmentVariables([string]$vd.physicalPath)
                        $wc = Join-Path $fiz 'web.config'
                        $etiket = '{0}{1}' -f $s.name, $app.path
                        if (-not (Test-Path $wc)) { $riskliConfig += "$etiket (web.config yok)"; continue }
                        try {
                            [xml]$x = Get-Content $wc -Raw
                            $tf = ''
                            $hr = $x.configuration.'system.web'.httpRuntime
                            if ($hr -and $hr.targetFramework) { $tf = [string]$hr.targetFramework }
                            if (-not $tf) {
                                $cm = $x.configuration.'system.web'.compilation
                                if ($cm -and $cm.targetFramework) { $tf = [string]$cm.targetFramework }
                            }
                            if (-not $tf) { $riskliConfig += "$etiket (targetFramework yok)" }
                            else {
                                try { if ([version]$tf -lt [version]'4.6.2') { $riskliConfig += "$etiket (targetFramework=$tf)" } } catch { }
                            }
                        } catch { $riskliConfig += "$etiket (web.config okunamadi)" }
                    }
                }
            }
        }
    }
    $r.Siteler = ($siteler -join '; ')
    $r.Baglantilar = ($baglantilar -join '; ')
    $r.RiskliUygulama = ($riskliConfig -join '; ')

    # --- Guvenlik duvari: 80/443 Any kaynaktan acik mi ---
    $acik = @()
    try {
        $kurallar = Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop
        foreach ($k in $kurallar) {
            $pf = $k | Get-NetFirewallPortFilter
            $portlar = @($pf.LocalPort)
            if (($portlar -contains '80') -or ($portlar -contains '443') -or ($portlar -contains 'Any' -and $k.DisplayName -match 'World Wide Web|HTTP')) {
                $af = $k | Get-NetFirewallAddressFilter
                if (@($af.RemoteAddress) -contains 'Any') { $acik += $k.DisplayName }
            }
        }
    } catch { $acik += '(okunamadi)' }
    $r.FW_80_443_HerkeseAcik = (($acik | Select-Object -Unique) -join '; ')

    # --- IIS gunluklerinde istismar izleri ---
    $r.LogIzleri = ''
    $r.LogOrnek = ''
    if ($LogTara -and $logKlasorleri.Count -gt 0) {
        $sinir = (Get-Date).AddDays(-$LogGun)
        $desen = '%E2%80%9D|%E2%80%9C|%E2%80%A8|%E2%80%A9|\(X\(|/\.\.\.+/|WinSxS'
        $say = 0; $ornek = @()
        foreach ($lk in ($logKlasorleri | Select-Object -Unique)) {
            if (-not (Test-Path $lk)) { continue }
            Get-ChildItem $lk -Filter *.log | Where-Object { $_.LastWriteTime -ge $sinir } | ForEach-Object {
                Select-String -Path $_.FullName -Pattern $desen | ForEach-Object {
                    $say++
                    if ($ornek.Count -lt 5) { $ornek += ($_.Filename + ': ' + $_.Line.Substring(0, [Math]::Min(300, $_.Line.Length))) }
                }
            }
        }
        $r.LogIzleri = $say
        $r.LogOrnek = ($ornek -join ' || ')
    }

    # --- Karar ---
    $durum = 'OK'
    if ($r.IIS -eq 'yok') { $durum = 'IIS YOK (yine de yamalayin)' }
    if ($net4 -eq 'yok' -and -not $r.NetFramework35) { $durum = 'ETKILENMEZ (.NET Fx yok)' }
    elseif ($r.KBKurulu -eq 'HAYIR') {
        if ($r.IIS -ne 'yok') { $durum = 'ACIL - IIS VAR, YAMA YOK' } else { $durum = 'YAMA YOK' }
    }
    elseif ($r.KBKurulu -like 'KISMEN*') {
        if ($r.IIS -ne 'yok') { $durum = 'ACIL - IIS VAR, YAMA EKSIK' } else { $durum = 'YAMA EKSIK' }
    }
    elseif ($r.KBKurulu -eq 'bilinmiyor') { $durum = 'ELLE KONTROL (platform listede yok)' }
    # Bu acik icin belirleyici olan System.Web.dll'in duzeltilmis surumde olmasidir; genel "reboot bekliyor"
    # isareti baska bir guncellemeden de gelebilir.
    if ($durum -eq 'OK' -or $durum -like 'IIS YOK*') {
        if ($r.DosyalarDuzeltilmis -eq 'HAYIR') {
            if ($rb) { $durum = 'YAMA VAR - REBOOT BEKLIYOR' }
            else { $durum = 'ELLE KONTROL - KB var ama System.Web eski' }
        }
        elseif ($rb) { $durum = $durum + ' (baska bir guncelleme reboot bekliyor)' }
    }
    if ($LogTara -and $r.LogIzleri -gt 0) { $durum = "$durum + LOGDA IZ ($($r.LogIzleri))" }
    $r.Durum = $durum

    New-Object PSObject -Property $r
}

# ---------------------------------------------------------------------------
# Hedef bu bilgisayarin kendisi mi? (ad, tam ad, herhangi bir IP'si ya da localhost)
# Kendi IP'sine WinRM ile baglanmak TrustedHosts/kimlik hatasina takilir; boyle hedefler yerelde taranir.
# ---------------------------------------------------------------------------
$YerelAdlar = @('localhost', '.', '::1', $env:COMPUTERNAME.ToLowerInvariant())
try { $YerelAdlar += ([System.Net.Dns]::GetHostEntry('')).HostName.ToLowerInvariant() } catch { }
try {
    foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        foreach ($ua in $ni.GetIPProperties().UnicastAddresses) { $YerelAdlar += $ua.Address.ToString().Split('%')[0].ToLowerInvariant() }
    }
} catch { }
function YerelMi([string]$ad) {
    $a = $ad.Trim().TrimEnd('.').ToLowerInvariant()
    return ($a -like '127.*') -or ($YerelAdlar -contains $a)
}

# ---------------------------------------------------------------------------
# Hedefleri topla
# ---------------------------------------------------------------------------
$hedefler = @()
if ($Sunucu) { $hedefler += $Sunucu }
if ($ListeDosyasi) {
    $hedefler += Get-Content $ListeDosyasi | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') }
}
$hedefler = @($hedefler | Select-Object -Unique)
if (-not $Yerel -and $hedefler.Count -eq 0) {
    throw 'Sunucu belirtin: -Sunucu a,b  ya da  -ListeDosyasi sunucular.txt  ya da  -Yerel'
}

$sonuclar = @()
if ($Yerel) {
    $sonuclar += & $Toplayici $LogTara.IsPresent $LogGun | Select-Object @{n='Hedef';e={'localhost'}}, *
} else {
    # Gecersiz adlar tum taramayi durdurmasin. -cnotmatch: Turkce Windows'ta harf duyarsiz eslesme buyuk 'I'yi [A-Za-z] icinde saymaz
    $gecersiz = @($hedefler | Where-Object { $_ -cnotmatch '^[A-Za-z0-9][A-Za-z0-9\.\-_]*$' })
    foreach ($g in $gecersiz) {
        $sonuclar += New-Object PSObject -Property ([ordered]@{ Hedef = $g; Sunucu = $g; Durum = 'ULASILAMADI'; Hata = 'gecersiz sunucu adi / IP' })
    }
    $hedefler = @($hedefler | Where-Object { $gecersiz -notcontains $_ })
    # Bu bilgisayarin kendisi listedeyse WinRM'siz, dogrudan burada taranir (bir kez; ayni makinenin her adi icin satir yazilir)
    $yerelHedefler = @($hedefler | Where-Object { YerelMi $_ })
    if ($yerelHedefler.Count -gt 0) {
        Write-Host ("{0}: bu bilgisayarin kendisi - WinRM'siz, yerel olarak taraniyor" -f ($yerelHedefler -join ', ')) -ForegroundColor Cyan
        $yerelSonuc = & $Toplayici $LogTara.IsPresent $LogGun
        foreach ($yh in $yerelHedefler) { $sonuclar += $yerelSonuc | Select-Object @{n='Hedef';e={$yh}}, * }
        $hedefler = @($hedefler | Where-Object { $yerelHedefler -notcontains $_ })
    }
    if ($hedefler.Count -gt 0) { Write-Host ("{0} sunucu taraniyor (WinRM)..." -f $hedefler.Count) -ForegroundColor Cyan }
    # Her sunucu ayri alt is: biten hemen raporlanir; baglantisi kopan / takilan sunucu digerlerini bekletmez.
    $p = @{
        ComputerName  = $hedefler
        ScriptBlock   = $Toplayici
        ArgumentList  = @($LogTara.IsPresent, $LogGun)
        ThrottleLimit = $EsZamanli
        SessionOption = (New-PSSessionOption -OpenTimeout 20000 -NoMachineProfile)
        AsJob         = $true
    }
    if ($Credential) { $p.Credential = $Credential }
    $is = $null
    if ($hedefler.Count -gt 0) { $is = Invoke-Command @p }
    $sinir = $SunucuZamanAsimiSn
    if ($LogTara) { $sinir += 300 }
    $t0 = Get-Date
    $biten = @{}
    $toplam = $(if ($is) { @($is.ChildJobs).Count } else { 0 })
    $terkEdildi = $false
    while ($is) {
        foreach ($c in @($is.ChildJobs)) {
            $h = [string]$c.Location
            if ($biten.ContainsKey($h)) { continue }
            if ($c.State -ne 'Completed' -and $c.State -ne 'Failed' -and $c.State -ne 'Stopped') { continue }
            $ev = $null
            $cikti = @(Receive-Job $c -ErrorAction SilentlyContinue -ErrorVariable ev)
            $biten[$h] = $true
            $veri = @($cikti | Where-Object { $_ -and $_.PSObject.Properties['Durum'] })
            if ($veri.Count -gt 0) {
                $sonuclar += $veri | Select-Object @{n='Hedef';e={$h}}, * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
                Write-Host ("{0}: tamam ({1}/{2})" -f $h, $biten.Count, $toplam)
            } else {
                $msj = ''
                if ($ev -and $ev.Count -gt 0) { $msj = [string]$ev[0].Exception.Message }
                elseif ($c.JobStateInfo.Reason) { $msj = [string]$c.JobStateInfo.Reason.Message }
                if (-not $msj) { $msj = 'sonuc gelmedi - baglanti tarama sirasinda koptu (sunucu yeniden basliyor olabilir); biraz sonra yeniden tarayin' }
                $sonuclar += New-Object PSObject -Property ([ordered]@{ Hedef = $h; Sunucu = $h; Durum = 'ULASILAMADI'; Hata = ($msj -split "`n")[0] })
                Write-Host ("{0}: ulasilamadi ({1}/{2})" -f $h, $biten.Count, $toplam) -ForegroundColor DarkGray
            }
        }
        if ($biten.Count -ge $toplam) { break }
        if (((Get-Date) - $t0).TotalSeconds -gt $sinir) {
            foreach ($c in @($is.ChildJobs)) {
                $h = [string]$c.Location
                if ($biten.ContainsKey($h)) { continue }
                $biten[$h] = $true
                $sonuclar += New-Object PSObject -Property ([ordered]@{ Hedef = $h; Sunucu = $h; Durum = 'ULASILAMADI';
                    Hata = "ZAMAN ASIMI / BAGLANTI KOPTU ($sinir sn) - sunucu yeniden basliyor ya da guncelleme yapilandiriyor olabilir; biraz sonra yeniden tarayin" })
                Write-Host ("{0}: {1} sn icinde yanit vermedi, atlandi (yeniden basliyor olabilir)" -f $h, $sinir) -ForegroundColor DarkYellow
            }
            $terkEdildi = $true
            break
        }
        Start-Sleep -Seconds 2
    }
    if ($is -and -not $terkEdildi) { Remove-Job $is -Force -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------------------
# Rapor
# ---------------------------------------------------------------------------
if (-not (Test-Path $CiktiKlasoru)) { New-Item -ItemType Directory -Path $CiktiKlasoru | Out-Null }
$zaman = Get-Date -Format 'yyyyMMdd-HHmm'
$csv = Join-Path $CiktiKlasoru "nemesiis-$zaman.csv"
$json = Join-Path $CiktiKlasoru "nemesiis-$zaman.json"

$kolonlar = 'Hedef','Sunucu','Durum','Platform','IsletimSistemi','Build','NetFramework4','NetFramework35','SystemWebSurum','SystemWebDuzeltilmis','SystemWeb35Surum','SystemWeb35Duzeltilmis',
            'GerekenKB','KBKurulu','EksikKB','DosyalarDuzeltilmis','RebootBekliyor','RebootNedeni','SonAcilis','IIS','AspNet45','Siteler','Baglantilar',
            'RiskliUygulama','FW_80_443_HerkeseAcik','LogIzleri','LogOrnek','Hata'
# Excel (Turkce) "4.8"i tarihe, "17763.9487"yi sayiya cevirmesin: bu sutunlar ="..." metin formulu olarak yazilir
$excelMetin = 'Build','NetFramework4','SystemWebSurum','SystemWeb35Surum'
$sonuclar | Select-Object $kolonlar | ForEach-Object {
    $satir = $_ | Select-Object *
    foreach ($k in $excelMetin) { if ($satir.$k) { $satir.$k = '="' + ([string]$satir.$k).Replace('"', '') + '"' } }
    $satir
} | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
ConvertTo-Json -InputObject @($sonuclar | Select-Object $kolonlar) -Depth 3 | Out-File -FilePath $json -Encoding utf8

Write-Host ''
foreach ($s in ($sonuclar | Sort-Object Durum)) {
    $renk = 'Green'
    if ($s.Durum -like 'ACIL*' -or $s.Durum -like '*LOGDA IZ*') { $renk = 'Red' }
    elseif ($s.Durum -like 'YAMA YOK*' -or $s.Durum -like 'YAMA EKSIK*' -or $s.Durum -like 'ULASILAMADI*' -or $s.Durum -like 'ELLE*' -or $s.Durum -like '*REBOOT*') { $renk = 'Yellow' }
    Write-Host ('{0,-20} {1,-40} {2,-26} .NET {3,-6} KB:{4}' -f $s.Sunucu, $s.Durum, $s.Platform, $s.NetFramework4, $s.KBKurulu) -ForegroundColor $renk
    if ($s.RiskliUygulama) { Write-Host ('{0,-20}   riskli uygulama: {1}' -f '', $s.RiskliUygulama) -ForegroundColor DarkYellow }
    if ($s.FW_80_443_HerkeseAcik) { Write-Host ('{0,-20}   80/443 herkese acik kural: {1}' -f '', $s.FW_80_443_HerkeseAcik) -ForegroundColor DarkYellow }
    if ($s.Hata) { Write-Host ('{0,-20}   hata: {1}' -f '', $s.Hata) -ForegroundColor DarkGray }
}
Write-Host ''
Write-Host "CSV : $csv" -ForegroundColor Cyan
Write-Host "JSON: $json" -ForegroundColor Cyan
if ($terkEdildi) { [Environment]::Exit(0) }
