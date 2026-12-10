# NemesIIS Tarama ve Yama Aracı

![NemesIIS: Windows / IIS sunucularını toplu tarayan ve eksik .NET Framework yamalarını kuran araç](docs/kapak.png)

**[⬇️ Son sürümü indir (NemesIIS.exe)](https://github.com/bayramcantaskin/NemesIIS/releases/latest/download/NemesIIS.exe)** ·
[Tüm sürümler](https://github.com/bayramcantaskin/NemesIIS/releases)

**CVE-2026-142748 "NemesIIS"** (USOM TR-26-1727) için Windows sunucularını toplu olarak tarayan ve eksik
.NET Framework güvenlik güncellemelerini kuran, çift tıklayarak çalışan küçük bir araç.

Açık, ASP.NET'in çalışma anında derleme yolunda kod enjeksiyonuna izin veren uzaktan kod çalıştırma açığıdır
(CVSS 9.8). .NET Framework 3.5 ve 4.6.2–4.8.1, Windows 10/11 ve Windows Server 2016/2019/2022/2025 etkilenir.

## Özellikler

- **Ağ keşfi:** IP bloğu (`192.168.1.0/24`, `192.168.1.10-50`, virgüllü liste) taranır. Ping, 80/443/445/5985
  portları, DNS adı ve HTTP başlıkları (IIS / ASP.NET) görülür. Seçilen adresler tarama listesine aktarılır.
- **Güvenlik taraması (WinRM):** İşletim sistemi ve build, .NET 4.x ve 3.5 sürümü, gereken KB'ler ve kurulu olup
  olmadıkları, `System.Web.dll` dosya sürümleri (yamanın gerçekten devrede olup olmadığı), bekleyen yeniden
  başlatma, IIS siteleri ve bağlantıları, riskli `web.config`'ler (`targetFramework` yok ya da 4.6.2'den eski),
  80/443'ü herkese açan güvenlik duvarı kuralları ve isteğe bağlı olarak IIS günlüklerinde saldırı izleri.
- **Toplu yama:** Eksik KB'ler Microsoft Update Kataloğu'ndan bir kez indirilir (Microsoft imzası doğrulanır),
  `\\sunucu\ADMIN$` ile kopyalanır ve sunucuda SYSTEM görevi olarak kurulur. Paket kurulamazsa Windows Update /
  WSUS denenir. Kurulum ve yeniden başlatma (hemen ya da planlı saatte) tamamen sunucudaki görev tarafından
  yapılır. Araç kapansa ya da sunucu yeniden başlasa bile iş yarıda kalmaz; araç kısa bağlantılarla durumu yoklar.
- **Yama öncesi ön kontrol:** Her sunucuda, indirme ve kopyalamadan önce sistem diskindeki boş alan ve
  kurulumun ihtiyaç duyduğu hizmetler denetlenir. Sorunlu sunucu, nedeni yazılarak atlanır.
- **Raporlar:** CSV (Excel uyumlu), JSON, HTML rapor ve saatli günlük dosyası `sonuc\` klasörüne yazılır.
- **Yeni sürüm bildirimi:** Microsoft yeni paket çıkardıkça KB eşlemeleri güncellenir. Yeni bir sürüm
  yayınlanınca pencerenin alt çubuğunda kırmızı **Yeni sürüm var** bağlantısı görünür.

## Gereksinimler

- Aracı çalıştıran bilgisayar: Windows 10/11 ya da Windows Server, .NET Framework 4.x (Windows'ta hazır gelir).
  Araç yönetici olarak açılır.
- Hedef sunucularda WinRM açık olmalı. Kapalıysa sunucuda bir kez:
  ```powershell
  winrm quickconfig
  ```
- Bağlanan hesap hedef sunucularda yönetici olmalı.
- IP adresiyle bağlanacaksanız, aracı çalıştıran bilgisayarda hedefler TrustedHosts listesinde olmalı ve
  "Farklı kullanıcıyla bağlan" ile açık kimlik bilgisi verilmeli:
  ```powershell
  Set-Item WSMan:\localhost\Client\TrustedHosts -Value "192.168.1.*" -Force
  ```
- Katalogdan indirme için aracı çalıştıran bilgisayarın internete çıkabilmesi yeterli; sunucuların internete
  çıkması gerekmez.

## Nasıl kullanılır

`NemesIIS.exe`'yi çift tıklayarak açın. Pencerenin altındaki **Nasıl kullanılır?** bağlantısı aynı rehberi
gösterir.

### 1. Ağ keşfi (isteğe bağlı)

1. **1. Ağ keşfi** sekmesinde IP bloğunu yazın: `192.168.1.0/24`, `192.168.1.10-50` ya da virgülle liste.
2. **AĞI KEŞFET**'e basın. IIS çalışan adresler otomatik işaretlenir.
3. **Seçilenleri listeye aktar** ya da **Seçilenleri HEMEN TARA** ile tarama sekmesine geçin.

### 2. Güvenlik taraması

1. **2. Güvenlik taraması** sekmesinde sunucu adlarını / IP'leri her satıra bir tane yazın ya da
   **Dosyadan yükle** ile bir metin dosyasından alın. Aracın çalıştığı bilgisayarı denetlemek
   için **Yalnızca bu bilgisayarı tara** kutusunu işaretleyin. Bu bilgisayarın adı ya da IP'si listede
   olursa da WinRM gerekmeden doğrudan taranır ve yamalanır.
2. Başka bir yönetici hesabı gerekiyorsa **Farklı kullanıcıyla bağlan**'ı işaretleyip kullanıcı adı ve şifreyi
   girin. Şifre hiçbir yere kaydedilmez ve komut satırında görünmez.
3. **IIS günlüklerinde istismar izi ara** işaretliyse son N günün IIS günlüklerinde saldırı izi de aranır
   (daha uzun sürer).
4. **TARA**'ya basın. Her sunucunun sonucu bittikçe günlükte görünür.

| Durum | Anlamı |
| --- | --- |
| `OK` | Yama kurulu ve sistem dosyaları güncel |
| `ACIL - IIS VAR, YAMA YOK` | IIS çalışıyor ve yama yok: önce bunları yamalayın |
| `YAMA EKSIK` / `KISMEN` | Gereken KB'lerden bazıları eksik (ör. Server 2016'da iki KB gerekir) |
| `YAMA VAR - REBOOT BEKLIYOR` | Kuruldu, yeniden başlatınca devreye girer |
| `ULASILAMADI` | WinRM kapalı, sunucu kapalı ya da tarama sırasında yeniden başladı |
| `... LOGDA IZ` | IIS günlüklerinde şüpheli istek bulundu: incelenmeli |

### 3. Toplu yama

1. Tabloda yamalanacak satırları seçin. Hiçbir satır seçili değilse eksiği olan bütün sunucular alınır.
2. **Microsoft Kataloğu'ndan .msu indir** işaretli kalsın (önerilir). Paketler bu bilgisayara bir kez indirilir,
   imzası doğrulanır ve sunuculara `ADMIN$` ile kopyalanır. İnternete çıkamayan bir bilgisayarda
   **.msu klasörü seç** ile elle indirilmiş paketleri gösterebilirsiniz.
3. Yeniden başlatmayı seçin:
   - **Yapma (elle yapacağım)**
   - **Hemen (2 dk sonra)**
   - **Planlı saatte:** ör. 03:00 (sunucunun saatine göre; geçmişse ertesi gün)

   Etki alanı denetleyicisi, POS ve benzeri kritik sunucularda **planlı saati** seçin.
4. **SEÇİLENLERE YAMA KUR**'a basın ve onaylayın. Önce her sunucuda ön kontrol yapılır:

   | Kontrol | Sorun olursa |
   | --- | --- |
   | Sistem diskinde en az 2 GB boş yer | Sunucu atlanır |
   | Windows Update (`wuauserv`), Windows Modules Installer (`TrustedInstaller`) devre dışı değil | Sunucu atlanır |
   | Görev Zamanlayıcı (`Schedule`) çalışıyor | Sunucu atlanır |
   | Bekleyen yeniden başlatma ya da süren başka bir kurulum | Yalnızca uyarı |

   Atlanan sunucunun nedeni *YamaAsamasi* sütununda `ON KONTROL BASARISIZ: ...` olarak görünür. Sorunu
   giderip yeniden deneyin.

   Ardından kurulum başlar. Her sunucunun aşaması tablodaki *YamaAsamasi* sütununda görünür.
5. Kurulum ve yeniden başlatmayı sunucunun kendisi yapar. Pencereyi kapatsanız ya da **Durdur**'a bassanız bile
   iş sunucuda devam eder; yalnızca ilerleme izlenmez.
6. Bitince tarama kendiliğinden yenilenir. Yeniden başlatmalardan sonra bir kez daha **TARA** yapın.

Planlı bir yeniden başlatmayı iptal etmek için ilgili sunucuda:

```powershell
shutdown /a
```

### 4. Raporlar

- **Sonuç klasörünü aç:** CSV (Excel'de doğrudan açılır), JSON ve yama sonuçları.
- **Rapor (HTML):** yazdırılabilir özet.
- **Günlüğü aç:** son işlemin saatli kaydı. Sorun bildirirken bu dosyayı gönderin.

`sonuc\` klasöründe sunucu adları, IP'ler ve kullanıcı adı bulunur; bu klasörü paylaşmayın.

## Betikleri doğrudan kullanmak

Pencere olmadan, PowerShell'den de çalışır:

```powershell
.\NemesIIS-Tarama.ps1 -Sunucu SUNUCU1,SUNUCU2 -Credential (Get-Credential) -LogTara
.\NemesIIS-Yama.ps1 -TaramaCsv .\sonuc\nemesiis-AAAAGGAA-SSdd.csv -KatalogdanIndir -YenidenBaslatSaat 03:00
```

## Derleme

İndirme gerekmez; Windows'taki .NET Framework 4 derleyicisi kullanılır:

```powershell
.\derle.cmd
```

`NemesIIS.exe` oluşur. Betikler (`NemesIIS-Tarama.ps1`, `NemesIIS-Yama.ps1`) exe'nin içine gömülüdür.

| Dosya | İçerik |
| --- | --- |
| `NemesIIS.cs` | Pencere, tarama/yama sekmesi, raporlar |
| `AgKesfi.cs` | Ağ keşfi sekmesi |
| `NemesIIS-Tarama.ps1` | Sunucularda bilgi toplayan tarama betiği |
| `NemesIIS-Yama.ps1` | Katalogdan indirme, kopyalama ve sunucu tarafı kurulum görevi |
| `derle.cmd`, `app.manifest`, `NemesIIS.ico` | Derleme, yönetici izni, simge |

İmzasız bir exe olduğu için bazı antivirüs ürünleri ilk açılışta uyarabilir.

## Uyarı

Yamadan sonra sunucu yeniden başlatılmadan koruma devreye girmez. Araç olduğu gibi sunulur; geniş çapta
kullanmadan önce bir test sunucusunda deneyin.

## Lisans

[MIT](LICENSE) — serbestçe kullanılabilir, değiştirilebilir ve dağıtılabilir; telif notu korunmalıdır.
Yazılım garanti verilmeden, olduğu gibi sunulur.

## Geliştirici

**Bayram Can Taşkın** — [www.bayramcantaskin.com](https://www.bayramcantaskin.com)
