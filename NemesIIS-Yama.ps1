<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) toplu yama kurulumu.

.DESCRIPTION
  Her hedefe isi kisa bir baglantiyla teslim eder; kurulumu sunucudaki SYSTEM zamanlanmis gorevi
  bastan sona KENDISI yapar (tum KB'ler sirayla, temizlik, yeniden baslatma). Arac sonra 15 sn'de bir
  kisa baglantilarla ilerlemeyi yoklar. Bu sayede:
    - sunucu yeniden baslasa / baglanti kopsa arac takilmaz (sunucu acilinca durumu yeniden okur),
    - pencere/betik kapansa bile sunucudaki kurulum ve planlanan yeniden baslatma devam eder,
    - ayni sunucuda gorev zaten calisiyorsa yenisi baslatilmaz, calisana baglanilir.
  Kaynak:
    - -YamaKlasoru'nda ya da -KatalogdanIndir ile Microsoft Update Katalogu'ndan alinan .msu (wusa ile);
      .msu kurulamazsa ya da yoksa Windows Update / WSUS (WSUS'ta yoksa dogrudan Microsoft Update).
  Kopyalama: once \\sunucu\ADMIN$ (hizli), olmazsa WinRM; sunucuda ayni boyutta dosya varsa kopyalanmaz.
  Temizlik: basarili / zaten kurulu KB'nin dosyalari silinir; hata olursa .msu yeniden deneme icin kalir.
  Yeniden baslatma (yalnizca gerekiyorsa): -YenidenBaslat = 120 sn sonra; -YenidenBaslatSaat '03:00' =
  o saatte (sunucu saati; gecmisse ertesi gun). Iptal: sunucuda shutdown /a
  On kontrol (her sunucuda, indirme/kopyalamadan once): sistem diskinde en az -MinBosGB (varsayilan 2) GB
  bos yer; Windows Update, Windows Modules Installer ve Gorev Zamanlayici hizmetleri devre disi olmamali.
  Sorun bulunan sunucu atlanir ve nedeni 'ON KONTROL BASARISIZ' olarak yazilir. Bekleyen yeniden baslatma
  ya da suren baska bir kurulum yalnizca uyari olarak bildirilir.
  Kurulumdan sonra sunucu yeniden baslatilmadan koruma devreye GIRMEZ.

.EXAMPLE
  .\NemesIIS-Yama.ps1 -Hedef '192.168.1.10=KB5137289','WEBSUNUCU=KB5137295,KB5134786' -Credential (Get-Credential) -KatalogdanIndir

.EXAMPLE
  .\NemesIIS-Yama.ps1 -TaramaCsv .\sonuc\nemesiis-20261210-1638.csv -KatalogdanIndir -YenidenBaslatSaat 03:00
#>
[CmdletBinding()]
param(
    [string[]]$Hedef,
    [string]$TaramaCsv,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$YamaKlasoru,
    [switch]$KatalogdanIndir,
    [switch]$YenidenBaslat,
    [string]$YenidenBaslatSaat,
    [int]$ZamanAsimiDk = 120,
    [int]$YoklamaSn = 15,
    [double]$MinBosGB = 2,
    [string]$CiktiKlasoru = (Join-Path $PSScriptRoot 'sonuc')
)
$ErrorActionPreference = 'Stop'

# --- hedef listesi: sunucu -> KB listesi (sirayla kurulur) ---
$harita = [ordered]@{}
function Ekle([string]$sunucu, [string]$kbMetin) {
    foreach ($k in ($kbMetin -split '[,; ]+' | Where-Object { $_ })) {
        $k = $k.Trim().ToUpper()
        if ($k -notmatch '^KB\d{6,8}$') { throw "Gecersiz KB '$k' ($sunucu)" }
        if (-not $harita.Contains($sunucu)) { $harita[$sunucu] = New-Object System.Collections.ArrayList }
        if (-not $harita[$sunucu].Contains($k)) { [void]$harita[$sunucu].Add($k) }
    }
}
foreach ($h in @($Hedef)) {
    if (-not $h) { continue }
    $p = $h.Split('=')
    if ($p.Count -ne 2) { throw "Hedef bicimi 'sunucu=KBnnnnnnn[,KBmmmmmmm]' olmali: $h" }
    Ekle $p[0].Trim() $p[1]
}
if ($TaramaCsv) {
    Import-Csv $TaramaCsv -Delimiter ';' | ForEach-Object {
        $ad = $_.Sunucu
        if ($_.PSObject.Properties['Hedef'] -and $_.Hedef) { $ad = $_.Hedef }
        if ($_.PSObject.Properties['EksikKB']) { if ($_.EksikKB) { Ekle $ad $_.EksikKB } }
        elseif ($_.KBKurulu -eq 'HAYIR' -and $_.GerekenKB) { Ekle $ad $_.GerekenKB }
    }
}
if ($harita.Count -eq 0) { throw 'Yama kurulacak hedef yok.' }
if ($YenidenBaslatSaat -and $YenidenBaslatSaat -notmatch '^([01]\d|2[0-3]):[0-5]\d$') { throw "YenidenBaslatSaat SS:dd olmali (or. 03:00): $YenidenBaslatSaat" }


# ---------------------------------------------------------------------------
# Sunucuda SYSTEM olarak calisan gorev (C:\Windows\Temp\NemesIIS\gorev.ps1).
# Ayarlarini gorev.json'dan okur, ilerlemeyi durum.json'a yazar. Istemciye bagli DEGILDIR.
# ---------------------------------------------------------------------------
$GorevMetni = @'
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:WINDIR 'Temp\NemesIIS'
$ayar = Get-Content (Join-Path $dir 'gorev.json') -Raw | ConvertFrom-Json
$durumYol = Join-Path $dir 'durum.json'
$durum = @{ Basladi = [string]$ayar.Basladi; Asama = 'basladi'; Sonuclar = @(); Bitti = $false; RebootNotu = '' }
function Kaydet { $durum.Guncelleme = (Get-Date).ToString('s'); ConvertTo-Json -InputObject $durum -Depth 4 | Set-Content -Path $durumYol -Encoding UTF8 }
function Asama([string]$t) { $durum.Asama = $t; Kaydet }

function WU-Kur([string]$kb, [string]$onNot) {
    Asama ($kb + ': ' + $onNot + 'Windows Update araniyor')
    $s = New-Object -ComObject Microsoft.Update.Session
    $s.ClientApplicationID = 'NemesIIS'
    $no = $kb.Substring(2)
    $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
    $wsus = ''
    if ($pol -and $pol.WUServer) { $wsus = [string]$pol.WUServer }
    $secim = 0; $col = $null; $netler = @()
    foreach ($ss in @(0, 2)) {          # 0 = varsayilan (WSUS varsa WSUS), 2 = dogrudan Microsoft/Windows Update
        if ($ss -eq 2 -and -not $wsus) { break }
        if ($ss -eq 2) { Asama ("$kb" + ": WSUS'ta ($wsus) yok, dogrudan Windows Update araniyor") }
        $ara = $s.CreateUpdateSearcher(); $ara.ServerSelection = $ss
        try { $r = $ara.Search("IsInstalled=0 and Type='Software'") } catch { $netler += "arama hatasi ($ss): " + $_.Exception.Message; continue }
        $col = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $r.Updates) {
            if ($u.Title -match '\.NET') { $netler += $u.Title }
            if (@($u.KBArticleIDs) -contains $no) {
                if (-not $u.EulaAccepted) { $u.AcceptEula() }
                [void]$col.Add($u)
            }
        }
        if ($col.Count -gt 0) { $secim = $ss; break }
    }
    if (-not $col -or $col.Count -eq 0) {
        $t = $onNot + 'BULUNAMADI'
        if ($wsus) { $t += " (WSUS: $wsus)" } else { $t += ' (Windows Update)' }
        if ($netler.Count -gt 0) { $t += ' | gorulen .NET: ' + (($netler | Select-Object -First 3) -join ' ; ') }
        return @{ Sonuc = $t; Reboot = $false }
    }
    Asama ($kb + ': indiriliyor: ' + $col.Item(0).Title)
    $d = $s.CreateUpdateDownloader(); $d.ServerSelection = $secim; $d.Updates = $col; [void]$d.Download()
    Asama ($kb + ': kuruluyor: ' + $col.Item(0).Title)
    $i = $s.CreateUpdateInstaller(); $i.Updates = $col
    $ir = $i.Install()
    $sn = "HATA (ResultCode $($ir.ResultCode), HResult $($ir.HResult))"
    if ($ir.ResultCode -eq 2) { $sn = 'KURULDU' } elseif ($ir.ResultCode -eq 3) { $sn = 'KURULDU (uyarili)' }
    return @{ Sonuc = $onNot + $sn; Reboot = [bool]$ir.RebootRequired }
}

function Kur([string]$kb, [string]$msu) {
    if ($msu -and (Test-Path $msu)) {
        Asama ($kb + ': kuruluyor (msu)')
        $p = Start-Process -FilePath "$env:WINDIR\System32\wusa.exe" -ArgumentList ('"' + $msu + '" /quiet /norestart') -Wait -PassThru
        $c = $p.ExitCode
        if ($c -eq 0) { return @{ Sonuc = 'KURULDU'; Reboot = $false } }
        if ($c -eq 3010) { return @{ Sonuc = 'KURULDU'; Reboot = $true } }
        if ($c -eq 2359302) { return @{ Sonuc = 'ZATEN KURULU'; Reboot = $false } }
        if ($c -eq -2145124329) { return (WU-Kur $kb 'msu uygun degil (on kosul eksik olabilir) -> ') }
        if ($c -eq -2145124330 -or $c -eq 1618) { return @{ Sonuc = "HATA: baska bir kurulum suruyor (kod $c) - biraz sonra yeniden deneyin"; Reboot = $false } }
        return (WU-Kur $kb "msu hatasi ($c) -> ")
    }
    return (WU-Kur $kb '')
}

try {
    $herhangiRb = $false
    $kbler = @($ayar.Kbler); $msuler = @($ayar.Msuler)
    for ($n = 0; $n -lt $kbler.Count; $n++) {
        $kb = [string]$kbler[$n]
        $msu = ''
        if ($n -lt $msuler.Count) { $msu = [string]$msuler[$n] }
        if (Get-HotFix -Id $kb -ErrorAction SilentlyContinue) { $sn = @{ Sonuc = 'ZATEN KURULU'; Reboot = $false } }
        else { try { $sn = Kur $kb $msu } catch { $sn = @{ Sonuc = 'HATA: ' + $_.Exception.Message; Reboot = $false } } }
        if ($sn.Reboot) { $herhangiRb = $true }
        $durum.Sonuclar += @{ KB = $kb; Sonuc = [string]$sn.Sonuc; Reboot = [bool]$sn.Reboot }
        if ([string]$sn.Sonuc -match 'KURULDU' -and $msu -and (Test-Path $msu)) { Remove-Item $msu -Force -ErrorAction SilentlyContinue }
        Kaydet
    }

    # Onceki calismalardan kalan, KB'si artik kurulu .msu'lari sil
    Asama 'temizlik'
    foreach ($eski in @(Get-ChildItem $dir -Filter '*.msu' -ErrorAction SilentlyContinue)) {
        if ($eski.Name -match '(kb\d{6,8})' -and (Get-HotFix -Id $Matches[1].ToUpper() -ErrorAction SilentlyContinue)) {
            Remove-Item $eski.FullName -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item (Join-Path $dir 'gorev.json') -Force -ErrorAction SilentlyContinue
    $kalan = @(Get-ChildItem $dir -Filter '*.msu' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    $temizNotu = $(if ($kalan.Count -eq 0) { 'gecici dosyalar temizlendi' } else { 'yeniden deneme icin kalan: ' + ($kalan -join ', ') })

    # Yeniden baslatma (yalnizca gerekiyorsa) - istemci bagli olmasa da burada yapilir
    $rbNot = ''
    if ($herhangiRb -and $ayar.Saat) {
        $p = ([string]$ayar.Saat).Split(':')
        $hz = (Get-Date).Date.AddHours([int]$p[0]).AddMinutes([int]$p[1])
        if ($hz -le (Get-Date).AddMinutes(5)) { $hz = $hz.AddDays(1) }
        $sn2 = [int][Math]::Ceiling(($hz - (Get-Date)).TotalSeconds)
        & shutdown.exe /r /t $sn2 /d p:2:17 /c ("NemesIIS: .NET guvenlik yamasi (CVE-2026-142748) icin " + $hz.ToString('dd.MM HH:mm') + " te yeniden baslatilacak. Iptal: shutdown /a") 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $rbNot = 'YENIDEN BASLATMA PLANLANDI: ' + $hz.ToString('dd.MM.yyyy HH:mm') + ' (iptal: shutdown /a)' }
        else { $rbNot = "yeniden baslatma planlanamadi (kod $LASTEXITCODE; zaten planli bir kapatma olabilir) - ELLE yapin" }
    } elseif ($herhangiRb -and $ayar.Hemen) {
        $rbNot = '120 sn sonra YENIDEN BASLATILIYOR'
    } elseif ($herhangiRb) { $rbNot = 'YENIDEN BASLATMA GEREKLI (elle yapin)' }
    $durum.RebootNotu = $rbNot
    $durum.TemizlikNotu = $temizNotu
    $durum.Asama = 'bitti'
    $durum.Bitti = $true
    Kaydet
    if ($herhangiRb -and $ayar.Hemen -and -not $ayar.Saat) {
        & shutdown.exe /r /t 120 /d p:2:17 /c "NemesIIS: .NET guvenlik yamasi (CVE-2026-142748) icin yeniden baslatiliyor" 2>&1 | Out-Null
    }
} catch {
    $durum.Sonuclar += @{ KB = '-'; Sonuc = 'GOREV HATASI: ' + $_.Exception.Message; Reboot = $false }
    $durum.Bitti = $true
    Kaydet
}
Unregister-ScheduledTask -TaskName 'NemesIIS-Yama' -Confirm:$false -ErrorAction SilentlyContinue
'@

# Isi sunucuya birakir ve gorevi baslatir (kisa surer). Gorev zaten calisiyorsa dokunmaz.
$Baslat = {
    param([string]$gorevMetni, [string[]]$kbler, [string[]]$msuler, [bool]$hemen, [string]$saat, [int]$sureDk)
    $ErrorActionPreference = 'Stop'
    $dir = Join-Path $env:WINDIR 'Temp\NemesIIS'
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $gorev = 'NemesIIS-Yama'
    $t = Get-ScheduledTask -TaskName $gorev -ErrorAction SilentlyContinue
    if ($t -and $t.State -eq 'Running') { return 'calisiyor' }
    if ($t) { Unregister-ScheduledTask -TaskName $gorev -Confirm:$false }
    $durumYol = Join-Path $dir 'durum.json'
    $basladi = (Get-Date).ToString('s')
    Set-Content -Path (Join-Path $dir 'gorev.ps1') -Value $gorevMetni -Encoding UTF8
    ConvertTo-Json -InputObject @{ Kbler = @($kbler); Msuler = @($msuler); Hemen = $hemen; Saat = $saat; Basladi = $basladi } |
        Set-Content -Path (Join-Path $dir 'gorev.json') -Encoding UTF8
    ConvertTo-Json -InputObject @{ Basladi = $basladi; Asama = 'gorev baslatiliyor'; Sonuclar = @(); Bitti = $false } |
        Set-Content -Path $durumYol -Encoding UTF8
    $eylem = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $dir 'gorev.ps1') + '"')
    $kim = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $ayar = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $sureDk) -AllowStartIfOnBatteries
    Register-ScheduledTask -TaskName $gorev -Action $eylem -Principal $kim -Settings $ayar -Force | Out-Null
    Start-ScheduledTask -TaskName $gorev
    'baslatildi'
}

# Yama oncesi on kontrol (kisa surer): kurulumu bastan engelleyecek sorunlari indirme/kopyalamadan once yakalar
$OnKontrol = {
    param([double]$minGB)
    $sorun = @(); $uyari = @()
    $surucu = $env:SystemDrive
    $disk = Get-WmiObject Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $surucu)
    $bos = [Math]::Round([double]$disk.FreeSpace / 1GB, 1)
    if ($bos -lt $minGB) { $sorun += ('{0} diskinde {1:N1} GB bos, en az {2} GB gerekli' -f $surucu, $bos, $minGB) }
    # wusa ve Windows Update icin wuauserv + TrustedInstaller; sunucudaki kurulum gorevi icin Schedule gerekir
    foreach ($h in @(@('wuauserv', 'Windows Update'), @('TrustedInstaller', 'Windows Modules Installer'), @('Schedule', 'Gorev Zamanlayici'))) {
        $w = Get-WmiObject Win32_Service -Filter ("Name='{0}'" -f $h[0])
        if (-not $w) { $sorun += ('{0} ({1}) hizmeti yok' -f $h[1], $h[0]) }
        elseif ($w.StartMode -eq 'Disabled') { $sorun += ('{0} ({1}) hizmeti devre disi - baslangic turunu Elle yapin' -f $h[1], $h[0]) }
        elseif ($h[0] -eq 'Schedule' -and $w.State -ne 'Running') { $sorun += 'Gorev Zamanlayici (Schedule) calismiyor' }
    }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $uyari += 'bekleyen bir yeniden baslatma var; bazi paketler ancak ondan sonra kurulabilir'
    }
    if (Get-Process -Name TiWorker, wusa -ErrorAction SilentlyContinue) {
        $uyari += 'sunucuda baska bir guncelleme islemi suruyor; kurulum onun bitmesini bekleyebilir'
    }
    New-Object PSObject -Property @{ Ad = $env:COMPUTERNAME; Surucu = $surucu; BosGB = $bos; Sorunlar = $sorun; Uyarilar = $uyari }
}

# Ilerlemeyi okur (kisa surer)
$Yokla = {
    param([string[]]$kbler)
    $dir = Join-Path $env:WINDIR 'Temp\NemesIIS'
    $metin = ''
    $yol = Join-Path $dir 'durum.json'
    if (Test-Path $yol) { $metin = [IO.File]::ReadAllText($yol) }
    $t = Get-ScheduledTask -TaskName 'NemesIIS-Yama' -ErrorAction SilentlyContinue
    $os = Get-WmiObject Win32_OperatingSystem
    $kurulu = @($kbler | Where-Object { Get-HotFix -Id $_ -ErrorAction SilentlyContinue })
    New-Object PSObject -Property @{
        Ad = $env:COMPUTERNAME
        Durum = $metin
        Gorev = $(if ($t) { [string]$t.State } else { 'yok' })
        Acilis = $os.ConvertToDateTime($os.LastBootUpTime).ToString('s')
        KuruluKB = ($kurulu -join ',')
    }
}

# --- Microsoft Update Katalogu: KB icin x64 .msu'yu indir (onbellekli) ve imzasini dogrula ---
$msuOnbellek = Join-Path $CiktiKlasoru 'msu'
function Get-KatalogMsu([string]$kb, [bool]$sunucuMu) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not (Test-Path $msuOnbellek)) { New-Item -ItemType Directory -Path $msuOnbellek | Out-Null }
    $tur = $(if ($sunucuMu) { 'sunucu' } else { 'istemci' })
    $isaret = Join-Path $msuOnbellek "$kb-$tur.txt"
    if (Test-Path $isaret) {
        $onceki = (Get-Content $isaret | Select-Object -First 1)
        if ($onceki -and (Test-Path $onceki)) { return $onceki }
    }
    $ara = Invoke-WebRequest -UseBasicParsing -Uri "https://www.catalog.update.microsoft.com/Search.aspx?q=$kb" -TimeoutSec 120
    $adaylar = @()
    foreach ($m in [regex]::Matches($ara.Content, '<a id=["'']?([0-9a-f\-]{36})_link["'']?[^>]*>\s*([^<]+?)\s*</a>')) {
        $baslik = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)
        if ($baslik -notmatch 'x64' -or $baslik -match 'ARM64') { continue }
        $puan = 0
        if ($sunucuMu -and $baslik -match 'Server') { $puan = 1 }
        if (-not $sunucuMu -and $baslik -notmatch 'Server') { $puan = 1 }
        $adaylar += New-Object PSObject -Property @{ Id = $m.Groups[1].Value; Baslik = $baslik; Puan = $puan }
    }
    $sec = $adaylar | Sort-Object Puan -Descending | Select-Object -First 1
    if (-not $sec) { throw "Katalogda $kb icin x64 paket bulunamadi" }
    $govde = 'updateIDs=' + [uri]::EscapeDataString('[{"size":0,"languages":"","uidInfo":"' + $sec.Id + '","updateID":"' + $sec.Id + '"}]')
    $dd = Invoke-WebRequest -UseBasicParsing -Method Post -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Body $govde -ContentType 'application/x-www-form-urlencoded' -TimeoutSec 120
    $url = ([regex]::Matches($dd.Content, "\.url\s*=\s*'([^']+\.msu)'") | Select-Object -First 1).Groups[1].Value
    if (-not $url) { throw "Katalog $kb icin indirme adresi vermedi" }
    if ($url -notmatch '^https?://[a-z0-9\.\-]+\.(windowsupdate|microsoft)\.com/') { throw "Beklenmeyen indirme adresi: $url" }
    $hedefDosya = Join-Path $msuOnbellek ([IO.Path]::GetFileName(([uri]$url).AbsolutePath))
    if (-not (Test-Path $hedefDosya)) {
        Write-Host ("Katalogdan indiriliyor: {0}" -f $sec.Baslik) -ForegroundColor Cyan
        $gecici = "$hedefDosya.indiriliyor"
        (New-Object Net.WebClient).DownloadFile($url, $gecici)
        Move-Item $gecici $hedefDosya -Force
    }
    $imza = Get-AuthenticodeSignature -FilePath $hedefDosya
    if ($imza.Status -ne 'Valid' -or $imza.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        Remove-Item $hedefDosya -Force -ErrorAction SilentlyContinue
        throw "Indirilen $kb dosyasinin Microsoft imzasi dogrulanamadi ($($imza.Status))"
    }
    Set-Content -Path $isaret -Value $hedefDosya
    return $hedefDosya
}

# --- Hedef bu bilgisayarin kendisi mi? (ad, tam ad, herhangi bir IP'si ya da localhost) ---
# Kendi IP'sine WinRM ile baglanmak TrustedHosts/kimlik hatasina takilir; boyle hedefte her sey dogrudan burada yapilir.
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

# Betik blogunu hedefte calistirir: $ses yoksa (yerel hedef) burada, varsa WinRM oturumunda
function HedefteCalistir($ses, [scriptblock]$blok, [object[]]$argumanlar = @()) {
    if ($null -eq $ses) { return & $blok @argumanlar }
    Invoke-Command -Session $ses -ScriptBlock $blok -ArgumentList $argumanlar
}

# --- .msu'yu sunucuya gonder: zaten varsa atla; once ADMIN$ (SMB, hizli), olmazsa WinRM ---
function MsuGonder([string]$sunucu, $ses, $msu, [string]$uzakDir) {
    $uzakYol = Join-Path $uzakDir $msu.Name
    $mevcut = HedefteCalistir $ses { param($p, $l) (Test-Path $p) -and ((Get-Item $p).Length -eq $l) } @($uzakYol, $msu.Length)
    if ($mevcut) { Write-Host ("{0}: {1} sunucuda zaten var, kopyalanmadi" -f $sunucu, $msu.Name) -ForegroundColor DarkGray; return $uzakYol }
    if ($null -eq $ses) {
        Copy-Item -Path $msu.FullName -Destination $uzakYol -Force
        Write-Host ("{0}: {1} yerel klasore kopyalandi" -f $sunucu, $msu.Name) -ForegroundColor Cyan
        return $uzakYol
    }

    $mb = $msu.Length / 1MB
    $t0 = Get-Date
    $surucu = $null
    try {
        $dp = @{ Name = ('NIS' + [guid]::NewGuid().ToString('N').Substring(0, 6)); PSProvider = 'FileSystem'; Root = "\\$sunucu\ADMIN$"; ErrorAction = 'Stop' }
        if ($Credential) { $dp.Credential = $Credential }
        $surucu = New-PSDrive @dp
        $hedefDir = "$($surucu.Name):\Temp\NemesIIS"
        if (-not (Test-Path $hedefDir)) { New-Item -ItemType Directory -Path $hedefDir | Out-Null }
        Write-Host ("{0}: {1} kopyalaniyor ({2:N0} MB, paylasim)..." -f $sunucu, $msu.Name, $mb) -ForegroundColor Cyan
        Copy-Item -Path $msu.FullName -Destination (Join-Path $hedefDir $msu.Name) -Force -ErrorAction Stop
        Write-Host ("{0}: kopyalandi ({1:N0} sn)" -f $sunucu, ((Get-Date) - $t0).TotalSeconds) -ForegroundColor Cyan
        return $uzakYol
    } catch {
        Write-Host ("{0}: paylasimla kopyalanamadi ({1}); WinRM ile kopyalaniyor ({2:N0} MB, yavas)..." -f $sunucu, ($_.Exception.Message -split "`n")[0], $mb) -ForegroundColor DarkYellow
    } finally {
        if ($surucu) { Remove-PSDrive -Name $surucu.Name -Force -ErrorAction SilentlyContinue }
    }
    Copy-Item -Path $msu.FullName -Destination $uzakYol -ToSession $ses -Force
    Write-Host ("{0}: kopyalandi ({1:N0} sn)" -f $sunucu, ((Get-Date) - $t0).TotalSeconds) -ForegroundColor Cyan
    return $uzakYol
}


# ---------------------------------------------------------------------------
# Calistir
# ---------------------------------------------------------------------------
if (-not (Test-Path $CiktiKlasoru)) { New-Item -ItemType Directory -Path $CiktiKlasoru | Out-Null }
$oturumAyari = New-PSSessionOption -OpenTimeout 20000 -OperationTimeout 120000 -NoMachineProfile
$sonuclar = New-Object System.Collections.ArrayList
$takip = [ordered]@{}

function SonucEkle($hedef, $ad, $kb, $sonuc, $rb) {
    [void]$sonuclar.Add((New-Object PSObject -Property @{ Hedef = $hedef; Sunucu = $ad; KB = $kb; Sonuc = $sonuc; Reboot = $rb }))
    $renk = 'Green'
    if ($sonuc -match 'HATA|BULUNAMADI|ZAMAN|YARIM|BAGLANILAMADI|ERISILEMIYOR|BASARISIZ' -and $sonuc -notmatch '^KURULDU') { $renk = 'Red' } elseif ($rb) { $renk = 'Yellow' }
    Write-Host ("{0}: >>> {1} {2}" -f $hedef, $kb, $sonuc) -ForegroundColor $renk
}

# 1) Hazirlik + teslim: sunucu basina sirayla (kopyalama), sonra gorev baslatilir
foreach ($sunucu in @($harita.Keys)) {
    $kbler = @($harita[$sunucu])
    $ses = $null
    try {
        if (YerelMi $sunucu) {
            Write-Host ("{0}: bu bilgisayarin kendisi - WinRM'siz, yerel olarak kurulacak" -f $sunucu) -ForegroundColor Cyan
        } else {
            $sp = @{ ComputerName = $sunucu; SessionOption = $oturumAyari }
            if ($Credential) { $sp.Credential = $Credential }
            $ses = New-PSSession @sp
        }
        $ok = HedefteCalistir $ses $OnKontrol @($MinBosGB)
        foreach ($u in @($ok.Uyarilar | Where-Object { $_ })) { Write-Host ("{0}: on kontrol uyarisi - {1}" -f $sunucu, $u) -ForegroundColor DarkYellow }
        $sorunlar = @($ok.Sorunlar | Where-Object { $_ })
        if ($sorunlar.Count -gt 0) {
            SonucEkle $sunucu ([string]$ok.Ad) ($kbler -join ',') ('ON KONTROL BASARISIZ: ' + ($sorunlar -join '; ')) $false
            continue
        }
        Write-Host ("{0}: on kontrol tamam ({1} bos: {2:N1} GB)" -f $sunucu, $ok.Surucu, [double]$ok.BosGB) -ForegroundColor DarkGray
        $msuler = @()
        $uzakDir = $null; $sunucuMu = $null
        foreach ($kb in $kbler) {
            $msu = $null
            if ($YamaKlasoru) {
                $msu = Get-ChildItem -Path $YamaKlasoru -Filter '*.msu' | Where-Object { $_.Name -match $kb } | Select-Object -First 1
            }
            if (-not $msu -and $KatalogdanIndir) {
                if ($null -eq $sunucuMu) { $sunucuMu = HedefteCalistir $ses { (Get-WmiObject Win32_OperatingSystem).ProductType -ne 1 } }
                try { $msu = Get-Item (Get-KatalogMsu $kb $sunucuMu) }
                catch { Write-Host ("{0}: {1} katalogdan alinamadi ({2}), Windows Update denenecek" -f $sunucu, $kb, $_.Exception.Message) -ForegroundColor DarkYellow }
            }
            $msuUzak = ''
            if ($msu) {
                if (-not $uzakDir) {
                    $uzakDir = HedefteCalistir $ses {
                        $d = Join-Path $env:WINDIR 'Temp\NemesIIS'; if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d | Out-Null }; $d }
                }
                $msuUzak = MsuGonder $sunucu $ses $msu $uzakDir
            } elseif ($YamaKlasoru -or $KatalogdanIndir) {
                Write-Host ("{0}: {1} icin .msu yok, Windows Update kullanilacak" -f $sunucu, $kb) -ForegroundColor DarkYellow
            }
            $msuler += $msuUzak
        }
        $sureDk = [Math]::Max(60, $ZamanAsimiDk * $kbler.Count + 30)
        $r = HedefteCalistir $ses $Baslat @($GorevMetni, [string[]]$kbler, [string[]]$msuler, $YenidenBaslat.IsPresent, $YenidenBaslatSaat, $sureDk)
        if ($r -eq 'calisiyor') { Write-Host ("{0}: sunucuda NemesIIS gorevi zaten calisiyor; yeni gorev baslatilmadi, onun sonucu izleniyor" -f $sunucu) -ForegroundColor DarkYellow }
        else { Write-Host ("{0}: {1} kurulumu sunucuya teslim edildi" -f $sunucu, ($kbler -join ' + ')) -ForegroundColor Cyan }
        $takip[$sunucu] = @{ Kbler = $kbler; Yazilan = 0; Asama = ''; Bitti = $false; SonErisim = Get-Date; Erisilemiyor = $false; Durmus = 0; Ad = '' }
    } catch {
        SonucEkle $sunucu '' ($kbler -join ',') ('BAGLANILAMADI: ' + ($_.Exception.Message -split "`n")[0]) $false
    } finally {
        if ($ses) { Remove-PSSession $ses -ErrorAction SilentlyContinue }
    }
}

# 2) Yoklama: her turda her sunucuya kisa, yeni bir baglanti
$baslangic = Get-Date
$enUzun = [Math]::Max(60, $ZamanAsimiDk * (($takip.Values | ForEach-Object { $_.Kbler.Count } | Measure-Object -Maximum).Maximum) + 30)
while (@($takip.Values | Where-Object { -not $_.Bitti }).Count -gt 0) {
    foreach ($sunucu in @($takip.Keys)) {
        $st = $takip[$sunucu]
        if ($st.Bitti) { continue }
        try {
            if (YerelMi $sunucu) { $y = & $Yokla ([string[]]$st.Kbler) }
            else {
                $ip = @{ ComputerName = $sunucu; ScriptBlock = $Yokla; ArgumentList = (, [string[]]$st.Kbler); SessionOption = $oturumAyari; ErrorAction = 'Stop' }
                if ($Credential) { $ip.Credential = $Credential }
                $y = Invoke-Command @ip
            }
        } catch {
            if (-not $st.Erisilemiyor) {
                Write-Host ("{0}: sunucuya erisilemiyor (yeniden basliyor olabilir), bekleniyor..." -f $sunucu) -ForegroundColor DarkYellow
                $st.Erisilemiyor = $true
            }
            if (((Get-Date) - $st.SonErisim).TotalMinutes -gt 45) {
                foreach ($kb in @($st.Kbler | Select-Object -Skip $st.Yazilan)) { SonucEkle $sunucu $st.Ad $kb 'ERISILEMIYOR (45 dk) - sunucuyu elle kontrol edin, sonra TARA' $false }
                $st.Bitti = $true
            }
            continue
        }
        if ($st.Erisilemiyor) { Write-Host ("{0}: yeniden erisildi (son acilis: {1})" -f $sunucu, $y.Acilis) -ForegroundColor Cyan; $st.Erisilemiyor = $false }
        $st.SonErisim = Get-Date
        $st.Ad = [string]$y.Ad

        $d = $null
        if ($y.Durum) { try { $d = $y.Durum | ConvertFrom-Json } catch { } }
        if ($d) {
            $liste = @($d.Sonuclar)
            for ($i = $st.Yazilan; $i -lt $liste.Count; $i++) {
                $s = $liste[$i]
                SonucEkle $sunucu $st.Ad ([string]$s.KB) ([string]$s.Sonuc) ([bool]$s.Reboot)
            }
            $st.Yazilan = [Math]::Max($st.Yazilan, $liste.Count)
            if ($d.Bitti) {
                if ($d.TemizlikNotu) { Write-Host ("{0}: {1}" -f $sunucu, $d.TemizlikNotu) }
                if ($d.RebootNotu) { SonucEkle $sunucu $st.Ad 'yeniden baslatma:' ([string]$d.RebootNotu) $true }
                $st.Bitti = $true
                continue
            }
            if ($d.Asama -and [string]$d.Asama -ne $st.Asama) { $st.Asama = [string]$d.Asama; Write-Host ("{0}: {1}" -f $sunucu, $st.Asama) }
        }

        # Gorev artik calismiyor ama bitmemis: sunucu yeniden baslamis ya da gorev oldurulmus
        if ($y.Gorev -ne 'Running') { $st.Durmus++ } else { $st.Durmus = 0 }
        if ($st.Durmus -ge 3) {
            $kurulu = @(([string]$y.KuruluKB).Split(',') | Where-Object { $_ })
            foreach ($kb in @($st.Kbler | Select-Object -Skip $st.Yazilan)) {
                if ($kurulu -contains $kb) { SonucEkle $sunucu $st.Ad $kb 'KURULDU (gorev yarida kesildi ama KB kurulu; sunucu yeniden baslamis olabilir) - TARA ile dogrulayin' $false }
                else { SonucEkle $sunucu $st.Ad $kb ('YARIM KALDI - gorev durdu (son acilis: ' + $y.Acilis + '); yeniden calistirin') $false }
            }
            $st.Bitti = $true
        }
    }
    if (((Get-Date) - $baslangic).TotalMinutes -gt $enUzun) {
        foreach ($sunucu in @($takip.Keys)) {
            $st = $takip[$sunucu]
            if ($st.Bitti) { continue }
            foreach ($kb in @($st.Kbler | Select-Object -Skip $st.Yazilan)) { SonucEkle $sunucu $st.Ad $kb "ZAMAN ASIMI ($enUzun dk) - kurulum sunucuda surebilir; sonra TARA" $false }
            $st.Bitti = $true
        }
        break
    }
    if (@($takip.Values | Where-Object { -not $_.Bitti }).Count -gt 0) { Start-Sleep -Seconds $YoklamaSn }
}

$csv = Join-Path $CiktiKlasoru ("nemesiis-yama-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmm'))
$sonuclar | Select-Object Hedef, Sunucu, KB, Sonuc, Reboot | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
Write-Host ''
Write-Host "YAMA SONUCU: $csv" -ForegroundColor Cyan
