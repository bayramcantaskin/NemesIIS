// NemesIIS (CVE-2026-142748) tarama araci - pencereli kabuk.
// Icine gomulu NemesIIS-Tarama.ps1'i calistirir, sonucu tabloda gosterir.
// Derleme: derle.cmd (Windows'taki .NET Framework csc.exe ile, C# 5).
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: AssemblyTitle("NemesIIS Tarama ve Yama Araci")]
[assembly: AssemblyDescription("CVE-2026-142748 (NemesIIS) icin toplu tarama ve .NET Framework yama kurulumu")]
[assembly: AssemblyProduct("NemesIIS")]
[assembly: AssemblyCompany("Bayram Can Ta\u015fk\u0131n - www.bayramcantaskin.com")]
[assembly: AssemblyCopyright("\u00a9 2026 Bayram Can Ta\u015fk\u0131n")]
[assembly: AssemblyVersion("1.1.1.0")]
[assembly: AssemblyFileVersion("1.1.1.0")]

static class Bilgi
{
    public const string Surum = "1.1.1";
    public const string Gelistirici = "Bayram Can Ta\u015fk\u0131n";
    public const string Site = "https://www.bayramcantaskin.com";
}

static class Program
{
    [STAThread]
    static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new AnaForm());
    }
}

partial class AnaForm : Form
{
    TextBox txtSunucular, txtKullanici, txtSifre, txtLog;
    CheckBox chkYerel, chkKimlik, chkLog;
    NumericUpDown numGun;
    Button btnTara, btnDosya, btnKlasor, btnYama, btnMsu;
    CheckBox chkKatalog, chkGizle;
    ComboBox cmbReboot;
    DateTimePicker dtSaat;
    Button btnDurdur, btnRapor, btnGunluk;
    StreamWriter gunluk;
    string gunlukYol;
    readonly object gunlukKilit = new object();
    volatile Process aktifPs;
    bool yamaSuruyor;
    readonly Dictionary<string, string> yamaSon = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    Label lblMsu;
    string msuKlasoru = "";
    DataGridView grid;
    Label lblDurum;
    string ciktiKlasoru;

    static readonly string[] Kolonlar = {
        "Hedef","Sunucu","Durum","YamaAsamasi","Platform","Build","NetFramework4","NetFramework35","GerekenKB","KBKurulu","EksikKB","DosyalarDuzeltilmis",
        "RebootBekliyor","SonAcilis","RebootNedeni","IIS","AspNet45","Baglantilar","RiskliUygulama","FW_80_443_HerkeseAcik",
        "LogIzleri","LogOrnek","SystemWebSurum","SystemWebDuzeltilmis","SystemWeb35Surum","SystemWeb35Duzeltilmis","IsletimSistemi","Siteler","Hata" };

    public AnaForm()
    {
        Text = "NemesIIS Tarama v" + Bilgi.Surum + " - CVE-2026-142748 (USOM TR-26-1727)";
        Width = 1560; Height = 820;
        StartPosition = FormStartPosition.CenterScreen;
        try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
        Font = new Font("Segoe UI", 9f);

        string exeKlasor = Path.GetDirectoryName(Application.ExecutablePath);
        ciktiKlasoru = Path.Combine(exeKlasor, "sonuc");

        var ust = new Panel { Dock = DockStyle.Top, Height = 190, Padding = new Padding(8) };

        var lbl1 = new Label { Text = "Sunucular (her satira bir ad / IP):", Left = 8, Top = 8, AutoSize = true };
        txtSunucular = new TextBox { Left = 8, Top = 28, Width = 360, Height = 150, Multiline = true, ScrollBars = ScrollBars.Vertical };
        btnDosya = new Button { Text = "Dosyadan yukle...", Left = 375, Top = 28, Width = 130 };
        btnDosya.Click += delegate {
            using (var d = new OpenFileDialog { Filter = "Metin|*.txt;*.csv|Tumu|*.*" })
                if (d.ShowDialog() == DialogResult.OK) txtSunucular.Text = File.ReadAllText(d.FileName);
        };

        chkYerel = new CheckBox { Text = "Yalnizca bu bilgisayari tara", Left = 375, Top = 65, AutoSize = true };
        chkKimlik = new CheckBox { Text = "Farkli kullaniciyla baglan", Left = 375, Top = 92, AutoSize = true };
        var lblK = new Label { Text = "Kullanici:", Left = 395, Top = 120, AutoSize = true };
        txtKullanici = new TextBox { Left = 460, Top = 117, Width = 180, Enabled = false };
        var lblS = new Label { Text = "Sifre:", Left = 395, Top = 150, AutoSize = true };
        txtSifre = new TextBox { Left = 460, Top = 147, Width = 180, UseSystemPasswordChar = true, Enabled = false };
        chkKimlik.CheckedChanged += delegate { txtKullanici.Enabled = txtSifre.Enabled = chkKimlik.Checked; };

        chkLog = new CheckBox { Text = "IIS gunluklerinde istismar izi ara, son", Left = 680, Top = 30, AutoSize = true, Checked = true };
        numGun = new NumericUpDown { Left = 935, Top = 28, Width = 55, Minimum = 1, Maximum = 365, Value = 14 };
        var lblGun = new Label { Text = "gun", Left = 995, Top = 31, AutoSize = true };

        btnTara = new Button { Text = "TARA", Left = 680, Top = 70, Width = 160, Height = 45, Font = new Font("Segoe UI", 11f, FontStyle.Bold) };
        btnTara.Click += delegate { Tara(); };
        btnKlasor = new Button { Text = "Sonuc klasorunu ac", Left = 850, Top = 70, Width = 160, Height = 45 };
        btnKlasor.Click += delegate {
            Directory.CreateDirectory(ciktiKlasoru);
            Process.Start("explorer.exe", "\"" + ciktiKlasoru + "\"");
        };
        var lblRb = new Label { Text = "Yeniden baslatma:", Left = 1030, Top = 31, AutoSize = true };
        cmbReboot = new ComboBox { Left = 1140, Top = 27, Width = 170, DropDownStyle = ComboBoxStyle.DropDownList };
        cmbReboot.Items.AddRange(new object[] { "Yapma (elle yapacagim)", "Hemen (2 dk sonra)", "Planli saatte:" });
        cmbReboot.SelectedIndex = 2;
        dtSaat = new DateTimePicker { Left = 1315, Top = 27, Width = 70, Format = DateTimePickerFormat.Custom, CustomFormat = "HH:mm", ShowUpDown = true,
            Value = DateTime.Today.AddHours(3) };
        cmbReboot.SelectedIndexChanged += delegate { dtSaat.Enabled = cmbReboot.SelectedIndex == 2; };
        btnDurdur = new Button { Text = "Durdur", Left = 1230, Top = 100, Width = 110, Enabled = false };
        btnDurdur.Click += delegate { Durdur(); };
        btnRapor = new Button { Text = "Rapor (HTML)", Left = 1345, Top = 100, Width = 110 };
        btnGunluk = new Button { Text = "Gunlugu ac", Left = 1460, Top = 100, Width = 100 };
        btnGunluk.Click += delegate { GunluguAc(); };
        btnRapor.Click += delegate { RaporYaz(); };
        chkGizle = new CheckBox { Text = "Ulasilamayanlari gizle", Left = 1230, Top = 132, AutoSize = true };
        chkGizle.CheckedChanged += delegate { FiltreUygula(); };
        btnYama = new Button { Text = "SECILENLERE YAMA KUR", Left = 1030, Top = 70, Width = 190, Height = 45,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), ForeColor = Color.DarkRed };
        btnYama.Click += delegate { YamaKur(); };
        chkKatalog = new CheckBox { Text = "Microsoft Katalogu'ndan .msu indir (onerilir)", Left = 1230, Top = 74, AutoSize = true, Checked = true };
        btnMsu = new Button { Text = ".msu klasoru sec (istege bagli)", Left = 1030, Top = 122, Width = 190 };
        lblMsu = new Label { Left = 1030, Top = 150, Width = 195, Height = 36, ForeColor = Color.DimGray, Text = "Kaynak: Windows Update / WSUS" };
        btnMsu.Click += delegate {
            using (var d = new FolderBrowserDialog { Description = "KB numarasini iceren .msu dosyalarinin klasoru (bos birakmak icin Iptal)" })
            {
                if (d.ShowDialog() == DialogResult.OK) msuKlasoru = d.SelectedPath;
                else msuKlasoru = "";
                KaynakYaz();
            }
        };
        lblDurum = new Label { Left = 680, Top = 125, Width = 340, Height = 60, ForeColor = Color.DimGray,
            Text = "Uzak tarama WinRM (5985) kullanir; hedefte yerel yonetici yetkisi gerekir.\r\nSonuc CSV/JSON olarak exe'nin yanindaki 'sonuc' klasorune yazilir." };

        ust.Controls.AddRange(new Control[] { lbl1, txtSunucular, btnDosya, chkYerel, chkKimlik, lblK, txtKullanici,
            lblS, txtSifre, chkLog, numGun, lblGun, btnTara, btnKlasor, lblDurum, lblRb, cmbReboot, dtSaat, chkKatalog, btnYama, btnMsu, lblMsu, btnDurdur, btnRapor, btnGunluk, chkGizle });
        chkKatalog.CheckedChanged += delegate { KaynakYaz(); };
        KaynakYaz();

        grid = new DataGridView {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells, SelectionMode = DataGridViewSelectionMode.FullRowSelect
        };
        foreach (var k in Kolonlar) grid.Columns.Add(k, k);

        txtLog = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = false, MaxLength = 0,
            ScrollBars = ScrollBars.Both, Font = new Font("Consolas", 8.5f), BackColor = Color.Black, ForeColor = Color.Gainsboro };

        var tabs = new TabControl { Dock = DockStyle.Fill };
        sekmeKesif = new TabPage("1. Ag kesfi (IP blogu)");
        sekmeTarama = new TabPage("2. Guvenlik taramasi");
        // tablo ile gunluk arasi surukle-buyut
        var bolucu = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, FixedPanel = FixedPanel.Panel2,
            SplitterWidth = 6, BackColor = Color.Silver };
        bolucu.Panel1.Controls.Add(grid);
        bolucu.Panel2.Controls.Add(txtLog);
        sekmeTarama.Controls.Add(bolucu);
        sekmeTarama.Controls.Add(ust);
        Shown += delegate { try { bolucu.SplitterDistance = Math.Max(100, bolucu.Height - 220); } catch { } };
        KesifSekmesiKur(sekmeKesif);
        tabs.TabPages.Add(sekmeKesif);
        tabs.TabPages.Add(sekmeTarama);
        sekmeler = tabs;
        Controls.Add(tabs);
        Controls.Add(AltCubuk());
        AyarlariYukle();
        Shown += delegate { GuncellemeyiDenetle(); };
    }

    TabControl sekmeler;

    // Alt cubuk: gelistirici baglantisi ve kullanim rehberi
    StatusStrip AltCubuk()
    {
        var cubuk = new StatusStrip { SizingGrip = false };
        var yardim = new ToolStripStatusLabel("Nasil kullanilir?") { IsLink = true };
        yardim.Click += delegate { NasilKullanilir(); };
        yeniSurum = new ToolStripStatusLabel { IsLink = true, Visible = false, LinkColor = Color.Red, ActiveLinkColor = Color.DarkRed,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold), Margin = new Padding(20, 3, 0, 2) };
        yeniSurum.Click += delegate { try { Process.Start(Guncelleme.SurumlerSayfasi); } catch { } };
        var bosluk = new ToolStripStatusLabel { Spring = true };
        var gel = new ToolStripStatusLabel("NemesIIS v" + Bilgi.Surum + "  |  Gelistirici: " + Bilgi.Gelistirici + "  |");
        var site = new ToolStripStatusLabel("www.bayramcantaskin.com") { IsLink = true };
        site.Click += delegate { try { Process.Start(Bilgi.Site); } catch { } };
        cubuk.Items.AddRange(new ToolStripItem[] { yardim, yeniSurum, bosluk, gel, site });
        return cubuk;
    }

    ToolStripStatusLabel yeniSurum;
    bool guncellemeKontrol = true;

    // Acilista arka planda GitHub'daki son surume bakar; daha yenisi varsa alt cubukta baglanti gosterir
    void GuncellemeyiDenetle()
    {
        if (!guncellemeKontrol) return;
        ThreadPool.QueueUserWorkItem(delegate {
            string etiket = Guncelleme.YeniSurum(Bilgi.Surum);
            if (etiket == null) return;
            try
            {
                BeginInvoke(new Action(delegate {
                    yeniSurum.Text = "Yeni surum var: " + etiket + " - indirmek icin tiklayin";
                    yeniSurum.ToolTipText = Guncelleme.SurumlerSayfasi;
                    yeniSurum.Visible = true;
                    Text += "   [yeni surum: " + etiket + "]";
                }));
            }
            catch { }   // pencere bu arada kapandiysa
        });
    }

    void NasilKullanilir()
    {
        var f = new Form { Text = "Nasil kullanilir?", Width = 720, Height = 600, StartPosition = FormStartPosition.CenterParent,
            Icon = Icon, MinimizeBox = false, ShowInTaskbar = false };
        var t = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
            Font = new Font("Segoe UI", 10f), BackColor = SystemColors.Window, Text = RehberMetni() };
        var alt = new Panel { Dock = DockStyle.Bottom, Height = 44 };
        var kapat = new Button { Text = "Kapat", Width = 100, Height = 30, Top = 7, Anchor = AnchorStyles.Top | AnchorStyles.Right };
        kapat.Left = alt.Width - 110; kapat.Click += delegate { f.Close(); };
        alt.Controls.Add(kapat);
        f.Controls.Add(t); f.Controls.Add(alt);
        f.Shown += delegate { kapat.Left = alt.ClientSize.Width - 112; t.SelectionLength = 0; kapat.Focus(); };
        f.ShowDialog(this);
    }

    static string RehberMetni()
    {
        return string.Join("\r\n", new[] {
            "NemesIIS v" + Bilgi.Surum + " - CVE-2026-142748 (USOM TR-26-1727) tarama ve yama araci",
            "",
            "1) AG KESFI (istege bagli)",
            "   - IP blogunu yazin: 192.168.1.0/24, 192.168.1.10-50 ya da virgulle ayrilmis liste.",
            "   - AGI KESFET'e basin. IIS calisan adresler otomatik isaretlenir.",
            "   - 'Secilenleri listeye aktar' ya da 'Secilenleri HEMEN TARA' ile 2. sekmeye gecin.",
            "",
            "2) GUVENLIK TARAMASI",
            "   - Sunucu adlarini / IP'leri her satira bir tane yazin ya da 'Dosyadan yukle' ile alin.",
            "     Bu bilgisayarin adi ya da IP'si listedeyse WinRM gerekmeden dogrudan taranir.",
            "   - Baska bir yonetici hesabi gerekiyorsa 'Farkli kullaniciyla baglan'i isaretleyin",
            "     (sifre hicbir yere kaydedilmez).",
            "   - 'IIS gunluklerinde istismar izi ara' isaretliyse saldiri izi de aranir (daha uzun surer).",
            "   - TARA'ya basin. Hedeflerde WinRM acik olmali (sunucuda: winrm quickconfig).",
            "",
            "   Durum sutunu:",
            "     OK                          yama kurulu ve dosyalar guncel",
            "     ACIL - IIS VAR, YAMA YOK    once bunlari yamalayin",
            "     YAMA EKSIK / KISMEN         gereken KB'lerden bazilari eksik",
            "     YAMA VAR - REBOOT BEKLIYOR  kuruldu, yeniden baslatinca devreye girer",
            "     ULASILAMADI                 WinRM kapali, sunucu kapali ya da yeniden basliyor",
            "     LOGDA IZ                    IIS gunluklerinde supheli istek var: incelenmeli",
            "",
            "3) TOPLU YAMA",
            "   - Tabloda yamalanacak satirlari secin (secim yoksa eksigi olan hepsi).",
            "   - 'Microsoft Katalogu'ndan .msu indir' isaretliyse paketler Microsoft Update Katalogu'ndan bir kez",
            "     indirilir, imzasi dogrulanir ve sunuculara ADMIN$ ile kopyalanir.",
            "   - Yeniden baslatma: Yapma / Hemen (2 dk sonra) / Planli saatte (or. 03:00).",
            "     Etki alani denetleyicisi, POS gibi kritik sunucularda PLANLI SAAT secin.",
            "   - Kurulumdan once her sunucuda on kontrol yapilir: sistem diskinde en az 2 GB bos yer,",
            "     Windows Update, Windows Modules Installer ve Gorev Zamanlayici hizmetleri. Sorun varsa",
            "     o sunucu atlanir ve nedeni YamaAsamasi sutununda 'ON KONTROL BASARISIZ' olarak yazilir.",
            "   - SECILENLERE YAMA KUR'a basin. Kurulum ve yeniden baslatmayi sunucunun kendisi",
            "     yapar; pencere kapansa da Durdur'a basilsa da is yarida kalmaz.",
            "   - Bitince tarama kendiliginden yenilenir. Yeniden baslatmadan sonra yeniden TARA yapin.",
            "",
            "4) RAPORLAR",
            "   - 'Sonuc klasorunu ac': CSV (Excel), JSON ve yama sonuclari.",
            "   - 'Rapor (HTML)': yazdirilabilir ozet.",
            "   - 'Gunlugu ac': son islemin saatli kaydi (sorun bildirirken bunu gonderin).",
            "",
            "IPUCLARI",
            "   - Tarama sirasinda yeniden baslayan sunucu birkac dakika sonra atlanir; sonra yeniden tarayin.",
            "   - Planli yeniden baslatmayi iptal etmek icin sunucuda: shutdown /a",
            "   - Yeni bir surum cikinca alt cubukta kirmizi 'Yeni surum var' baglantisi gorunur.",
            "     KB eslesmeleri Microsoft'un yeni paketleriyle degisebilir; guncel surumu kullanin.",
            "",
            "Gelistirici: " + Bilgi.Gelistirici + " - www.bayramcantaskin.com"
        });
    }
    TabPage sekmeKesif, sekmeTarama;

    // Kesif sekmesinden cagrilir: secilenleri listeye koyar, sekmeye gecer, istenirse taramayi baslatir
    internal void TaramayaGonder(IList<string> hedefler, bool hemenBaslat)
    {
        chkYerel.Checked = false;
        txtSunucular.Text = string.Join("\r\n", hedefler);
        sekmeler.SelectedTab = sekmeTarama;
        if (hemenBaslat && btnTara.Enabled) Tara();
    }

    void Yaz(string s)
    {
        if (s == null) return;
        if (InvokeRequired)
        {
            GunlugeYaz(s);   // dosyaya hemen (is parcaciginda), ekrana UI is parcaciginda
            BeginInvoke(new Action<string>(EkranaYaz), s);
            return;
        }
        GunlugeYaz(s);
        EkranaYaz(s);
    }

    void GunlugeYaz(string s)
    {
        lock (gunlukKilit)
        {
            if (gunluk == null) return;
            try { gunluk.WriteLine("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + s); } catch { }
        }
    }

    void GunlukAc(string tur)
    {
        lock (gunlukKilit)
        {
            try
            {
                Directory.CreateDirectory(ciktiKlasoru);
                gunlukYol = Path.Combine(ciktiKlasoru, "gunluk-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + tur + ".log");
                gunluk = new StreamWriter(gunlukYol, false, new UTF8Encoding(true)) { AutoFlush = true };
                gunluk.WriteLine("NemesIIS " + tur + " - " + DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss") + " - " + Environment.MachineName +
                    " - baglanan: " + (chkKimlik.Checked ? txtKullanici.Text.Trim() : Environment.UserName));
            }
            catch { gunluk = null; }
        }
    }

    void GunlukKapat()
    {
        lock (gunlukKilit) { if (gunluk != null) { try { gunluk.Dispose(); } catch { } gunluk = null; } }
    }

    void GunluguAc()
    {
        string yol = gunlukYol;
        if (yol == null || !File.Exists(yol))
        {
            var son = Directory.Exists(ciktiKlasoru) ? new DirectoryInfo(ciktiKlasoru).GetFiles("gunluk-*.log").OrderByDescending(f => f.LastWriteTime).FirstOrDefault() : null;
            if (son == null) { MessageBox.Show("Henuz gunluk yok."); return; }
            yol = son.FullName;
        }
        try { Process.Start("notepad.exe", "\"" + yol + "\""); } catch (Exception ex) { MessageBox.Show(ex.Message); }
    }

    void EkranaYaz(string s)
    {
        txtLog.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + s + "\r\n");
        if (!yamaSuruyor) return;
        // "hedef: mesaj" satirlarini tablodaki ilgili sunucunun YamaAsamasi hucresine yaz
        int i = s.IndexOf(": ");
        if (i <= 0) return;
        string hedef = s.Substring(0, i).Trim(), mesaj = s.Substring(i + 2).Trim();
        int kH = Array.IndexOf(Kolonlar, "Hedef"), kA = Array.IndexOf(Kolonlar, "YamaAsamasi");
        foreach (DataGridViewRow r in grid.Rows)
        {
            if (!string.Equals(Convert.ToString(r.Cells[kH].Value), hedef, StringComparison.OrdinalIgnoreCase)) continue;
            if (mesaj.StartsWith(">>> "))
            {
                mesaj = mesaj.Substring(4);
                string onceki;
                if (yamaSon.TryGetValue(hedef, out onceki) && onceki.StartsWith("SONUC: ")) mesaj = onceki + " | " + mesaj;
                else mesaj = "SONUC: " + mesaj;
                yamaSon[hedef] = mesaj;
            }
            r.Cells[kA].Value = mesaj;
            if (mesaj.StartsWith("SONUC: "))
                r.Cells[kA].Style.BackColor = System.Text.RegularExpressions.Regex.IsMatch(mesaj, "HATA|BULUNAMADI|ZAMAN|BAGLANILAMADI|BASARISIZ|YARIM|ERISILEMIYOR") ? Color.FromArgb(255, 170, 170) : Color.FromArgb(190, 235, 190);
            else r.Cells[kA].Style.BackColor = Color.FromArgb(200, 225, 255);
        }
    }

    static string Tirnak(string s) { return "'" + s.Replace("'", "''") + "'"; }

    void Tara()
    {
        var sunucular = txtSunucular.Text
            .Split(new[] { '\r', '\n', ',', ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith("#")).Distinct().ToList();
        if (!chkYerel.Checked && sunucular.Count == 0) { MessageBox.Show("Sunucu girin ya da 'Yalnizca bu bilgisayari tara'yi secin."); return; }
        if (chkKimlik.Checked && txtKullanici.Text.Trim().Length == 0) { MessageBox.Show("Kullanici adi girin."); return; }

        AyarlariKaydet();
        string ps1 = BetikCikar("NemesIIS-Tarama.ps1");
        Directory.CreateDirectory(ciktiKlasoru);

        var cmd = new StringBuilder();
        cmd.Append("[Console]::OutputEncoding=[Text.Encoding]::UTF8; $a=@{ CiktiKlasoru=" + Tirnak(ciktiKlasoru) + " }; ");
        if (chkYerel.Checked) cmd.Append("$a.Yerel=$true; ");
        else cmd.Append("$a.Sunucu=@(" + string.Join(",", sunucular.Select(Tirnak)) + "); ");
        if (chkLog.Checked) cmd.Append("$a.LogTara=$true; $a.LogGun=" + (int)numGun.Value + "; ");
        if (!chkYerel.Checked) cmd.Append(KimlikKomutu());
        cmd.Append("& " + Tirnak(ps1) + " @a");

        DateTime baslangic = DateTime.Now;
        grid.Rows.Clear();
        txtLog.Clear();
        lblDurum.ForeColor = Color.DarkBlue;
        lblDurum.Text = chkYerel.Checked ? "Bu bilgisayar taraniyor..." : sunucular.Count + " sunucu taraniyor...";
        PsCalistir(cmd.ToString(), chkYerel.Checked ? "" : Sifre(), ps1, delegate { Bitti(baslangic); }, "tarama");
    }

    void KaynakYaz()
    {
        string k = "Kaynak: ";
        if (msuKlasoru != "") k += msuKlasoru + ", yoksa ";
        k += chkKatalog.Checked ? "Microsoft Katalogu" : "Windows Update / WSUS";
        lblMsu.Text = k;
    }

    string RebootAciklama()
    {
        if (cmbReboot.SelectedIndex == 1) return "HEMEN - gerekirse 120 sn uyariyla OTOMATIK yeniden baslatilir!";
        if (cmbReboot.SelectedIndex == 2) return "PLANLI - gerekirse sunucu saatiyle " + dtSaat.Value.ToString("HH:mm") +
            "'te (gecmisse ertesi gun) yeniden baslatilir. Iptal: sunucuda 'shutdown /a'";
        return "yapilmayacak (elle yapilmali; yapilmadan koruma baslamaz)";
    }

    void Durdur()
    {
        var p = aktifPs;
        if (p == null) return;
        if (MessageBox.Show("Calisan islem durdurulsun mu?\r\n\r\nSunucularda baslamis kurulumlar ve secilen yeniden baslatma " +
                "sunucuda yine de yapilir; yalnizca ilerleme izlenmez. Sonra TARA ile durumu kontrol edin.", "Durdur",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        try { Process.Start(new ProcessStartInfo("taskkill.exe", "/PID " + p.Id + " /T /F") { CreateNoWindow = true, UseShellExecute = false }); }
        catch (Exception ex) { Yaz("Durdurulamadi: " + ex.Message); }
        Yaz("--- kullanici tarafindan durduruldu ---");
    }

    void FiltreUygula()
    {
        int kD = Array.IndexOf(Kolonlar, "Durum");
        grid.CurrentCell = null;
        foreach (DataGridViewRow r in grid.Rows)
            r.Visible = !(chkGizle.Checked && Convert.ToString(r.Cells[kD].Value).StartsWith("ULASILAMADI"));
    }

    static string H(string s) { return System.Net.WebUtility.HtmlEncode(s ?? ""); }

    void RaporYaz()
    {
        if (grid.Rows.Count == 0) { MessageBox.Show("Once TARA calistirin."); return; }
        string[] kol = { "Hedef", "Sunucu", "Durum", "YamaAsamasi", "Platform", "NetFramework4", "NetFramework35", "KBKurulu", "EksikKB",
                         "DosyalarDuzeltilmis", "RebootBekliyor", "SonAcilis", "IIS", "Baglantilar", "LogIzleri" };
        var satirlar = grid.Rows.Cast<DataGridViewRow>().ToList();
        Func<DataGridViewRow, string> durum = r => Hucre(r, "Durum");
        int tamam = satirlar.Count(r => durum(r).StartsWith("OK") || durum(r).StartsWith("ETKILENMEZ"));
        int acil = satirlar.Count(r => durum(r).StartsWith("ACIL") || durum(r).Contains("LOGDA IZ"));
        int ulas = satirlar.Count(r => durum(r).StartsWith("ULASILAMADI"));
        int diger = satirlar.Count - tamam - acil - ulas;
        int iz = satirlar.Count(r => { int n; return int.TryParse(Hucre(r, "LogIzleri"), out n) && n > 0; });

        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><title>NemesIIS raporu</title><style>");
        sb.Append("body{font:14px Segoe UI,Arial,sans-serif;margin:24px;color:#222}h1{font-size:20px;margin:0 0 4px}");
        sb.Append(".alt{color:#666;margin-bottom:16px}.kutular{display:flex;gap:12px;margin:12px 0 20px;flex-wrap:wrap}");
        sb.Append(".kutu{padding:10px 16px;border-radius:6px;min-width:120px}.kutu b{display:block;font-size:24px}");
        sb.Append(".y{background:#dcf5dc}.k{background:#ffd0d0}.s{background:#fff0be}.g{background:#eee}");
        sb.Append("table{border-collapse:collapse;width:100%;font-size:12px}th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}");
        sb.Append("th{background:#f3f3f3;position:sticky;top:0}tr.k td{background:#ffe3e3}tr.s td{background:#fff7da}tr.y td{background:#eef9ee}tr.g td{color:#888}");
        sb.Append("</style></head><body>");
        sb.Append("<h1>NemesIIS (CVE-2026-142748) durum raporu</h1>");
        sb.Append("<div class=\"alt\">USOM TR-26-1727 &middot; Microsoft .NET Framework / ASP.NET uzaktan kod calistirma &middot; Rapor: " +
            H(DateTime.Now.ToString("dd.MM.yyyy HH:mm")) + " &middot; " + H(Environment.MachineName) + "</div>");
        sb.Append("<div class=\"kutular\">");
        sb.AppendFormat("<div class=\"kutu y\"><b>{0}</b>Yamali / etkilenmez</div>", tamam);
        sb.AppendFormat("<div class=\"kutu k\"><b>{0}</b>ACIL (IIS var, yama yok/eksik)</div>", acil);
        sb.AppendFormat("<div class=\"kutu s\"><b>{0}</b>Yama yok / reboot / kontrol</div>", diger);
        sb.AppendFormat("<div class=\"kutu g\"><b>{0}</b>Ulasilamadi</div>", ulas);
        sb.AppendFormat("<div class=\"kutu {1}\"><b>{0}</b>Gunlukte istismar izi olan</div>", iz, iz > 0 ? "k" : "y");
        sb.Append("</div><table><thead><tr>");
        foreach (var k in kol) sb.Append("<th>" + H(k) + "</th>");
        sb.Append("</tr></thead><tbody>");
        foreach (var r in satirlar.OrderBy(r => durum(r).StartsWith("ACIL") ? 0 : durum(r).StartsWith("OK") ? 2 : durum(r).StartsWith("ULASILAMADI") ? 3 : 1))
        {
            string d = durum(r);
            string c = d.StartsWith("ACIL") || d.Contains("LOGDA IZ") ? "k" : d.StartsWith("OK") || d.StartsWith("ETKILENMEZ") ? "y" : d.StartsWith("ULASILAMADI") ? "g" : "s";
            sb.Append("<tr class=\"" + c + "\">");
            foreach (var k in kol) sb.Append("<td>" + H(Hucre(r, k)) + "</td>");
            sb.Append("</tr>");
        }
        sb.Append("</tbody></table><p class=\"alt\">Yamali sayilmasi icin System.Web.dll surumleri MSRC duzeltilmis derlemeleriyle karsilastirilmistir " +
            "(4.8: 4.8.4813, 4.8.1: 4.8.9366, 3.5: 2.0.50727.8990/9077/9192).</p></body></html>");

        Directory.CreateDirectory(ciktiKlasoru);
        string yol = Path.Combine(ciktiKlasoru, "nemesiis-rapor-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".html");
        File.WriteAllText(yol, sb.ToString(), new UTF8Encoding(true));
        try { Process.Start(yol); } catch { }
    }

    // --- ayarlar: %APPDATA%\NemesIIS\ayarlar.txt (sifre SAKLANMAZ) ---
    static string AyarDosyasi { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NemesIIS", "ayarlar.txt"); } }

    void AyarlariYukle()
    {
        try
        {
            if (!File.Exists(AyarDosyasi)) return;
            var a = File.ReadAllLines(AyarDosyasi, Encoding.UTF8).Where(l => l.Contains("="))
                .ToDictionary(l => l.Substring(0, l.IndexOf('=')), l => l.Substring(l.IndexOf('=') + 1));
            string v;
            if (a.TryGetValue("sunucular", out v)) txtSunucular.Text = v.Replace("|", "\r\n");
            if (a.TryGetValue("kimlik", out v)) chkKimlik.Checked = v == "1";
            if (a.TryGetValue("log", out v)) chkLog.Checked = v == "1";
            int n;
            if (a.TryGetValue("logGun", out v) && int.TryParse(v, out n) && n >= 1 && n <= 365) numGun.Value = n;
            if (a.TryGetValue("katalog", out v)) chkKatalog.Checked = v == "1";
            if (a.TryGetValue("reboot", out v) && int.TryParse(v, out n) && n >= 0 && n <= 2) cmbReboot.SelectedIndex = n;
            DateTime t;
            if (a.TryGetValue("saat", out v) && DateTime.TryParseExact(v, "HH:mm", null, System.Globalization.DateTimeStyles.None, out t)) dtSaat.Value = DateTime.Today.Add(t.TimeOfDay);
            if (a.TryGetValue("gizle", out v)) chkGizle.Checked = v == "1";
            if (a.TryGetValue("guncellemeKontrol", out v)) guncellemeKontrol = v != "0";
        }
        catch { }
    }

    void AyarlariKaydet()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(AyarDosyasi));
            var sunucular = txtSunucular.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => x != "");
            File.WriteAllLines(AyarDosyasi, new[] {
                "sunucular=" + string.Join("|", sunucular),
                "kimlik=" + (chkKimlik.Checked ? "1" : "0"),
                "log=" + (chkLog.Checked ? "1" : "0"),
                "logGun=" + (int)numGun.Value,
                "katalog=" + (chkKatalog.Checked ? "1" : "0"),
                "reboot=" + cmbReboot.SelectedIndex,
                "saat=" + dtSaat.Value.ToString("HH:mm"),
                "gizle=" + (chkGizle.Checked ? "1" : "0"),
                "guncellemeKontrol=" + (guncellemeKontrol ? "1" : "0") }, Encoding.UTF8);
        }
        catch { }
    }

    string Sifre() { return chkKimlik.Checked ? txtSifre.Text : ""; }

    string KimlikKomutu()
    {
        if (!chkKimlik.Checked) return "";
        return "$a.Credential=New-Object System.Management.Automation.PSCredential(" +
            Tirnak(txtKullanici.Text.Trim()) + ",(ConvertTo-SecureString $input_sifre -AsPlainText -Force)); Remove-Variable input_sifre; ";
    }

    // gomulu betigi gecici klasore cikarir
    static string BetikCikar(string ad)
    {
        string yol = Path.Combine(Path.GetTempPath(), Path.GetFileNameWithoutExtension(ad) + "-" + Guid.NewGuid().ToString("N") + ".ps1");
        using (var st = Assembly.GetExecutingAssembly().GetManifestResourceStream(ad))
        using (var fs = File.Create(yol)) st.CopyTo(fs);
        return yol;
    }

    bool mesgul;
    void Mesgul(bool m) { mesgul = m; btnTara.Enabled = btnYama.Enabled = !m; btnDurdur.Enabled = m; }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (mesgul && MessageBox.Show(
                "Tarama / yama hala suruyor. Kapatirsaniz ilerleme izlenmez ve sonuc dosyasi yazilmaz; " +
                "sunucularda baslamis kurulumlar ve secilen yeniden baslatma yine de yapilir. Sonra TARA ile kontrol edin." +
                "\r\n\r\nYine de kapatilsin mi?",
                "Islem suruyor", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        { e.Cancel = true; return; }
        AyarlariKaydet();
        var p = aktifPs;
        if (p != null) { try { Process.Start(new ProcessStartInfo("taskkill.exe", "/PID " + p.Id + " /T /F") { CreateNoWindow = true, UseShellExecute = false }); } catch { } }
        base.OnFormClosing(e);
    }

    void PsCalistir(string komut, string sifre, string silinecek, Action bitince, string tur)
    {
        Mesgul(true);
        GunlukAc(tur);
        var t = new Thread(delegate () {
            try
            {
                // 1. satir: sifre (bos olabilir), 2. satir: komut. Sifre komut satirinda/islem listesinde gorunmez.
                var psi = new ProcessStartInfo("powershell.exe",
                    "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"$input_sifre=[Console]::In.ReadLine(); $k=[Console]::In.ReadLine(); Invoke-Expression $k\"") {
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
                };
                using (var p = Process.Start(psi))
                {
                    aktifPs = p;
                    p.OutputDataReceived += (s, e) => Yaz(e.Data);
                    p.ErrorDataReceived += (s, e) => Yaz(e.Data);
                    p.BeginOutputReadLine(); p.BeginErrorReadLine();
                    p.StandardInput.WriteLine(sifre);
                    p.StandardInput.WriteLine(komut);
                    p.StandardInput.Close();
                    p.WaitForExit();
                }
            }
            catch (Exception ex) { Yaz("HATA: " + ex.Message); }
            finally { aktifPs = null; GunlukKapat(); try { File.Delete(silinecek); } catch { } }
            BeginInvoke(new Action(delegate { Mesgul(false); bitince(); }));
        });
        t.IsBackground = true;
        t.Start();
    }

    // Ad / IP bu bilgisayarin kendisini mi gosteriyor? (localhost, 127.x, bilgisayar adi, tam adi ya da kendi IP'lerinden biri)
    static bool BuBilgisayarMi(string ad)
    {
        if (string.IsNullOrWhiteSpace(ad)) return false;
        string a = ad.Trim().TrimEnd('.');
        if (a.Equals("localhost", StringComparison.OrdinalIgnoreCase) || a.StartsWith("127.") || a == "::1") return true;
        if (a.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)) return true;
        try
        {
            if (a.Equals(System.Net.Dns.GetHostEntry("").HostName, StringComparison.OrdinalIgnoreCase)) return true;
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    if (a.Equals(ua.Address.ToString().Split('%')[0], StringComparison.OrdinalIgnoreCase)) return true;
        }
        catch { }
        return false;
    }

    string Hucre(DataGridViewRow r, string kolon) { return Convert.ToString(r.Cells[Array.IndexOf(Kolonlar, kolon)].Value); }

    void YamaKur()
    {
        // secili satirlar; hic secim yoksa yamasi eksik olanlarin hepsi
        var satirlar = grid.SelectedRows.Cast<DataGridViewRow>().ToList();
        if (satirlar.Count == 0)
            satirlar = grid.Rows.Cast<DataGridViewRow>().Where(r => Hucre(r, "EksikKB") != "").ToList();
        var hedefler = satirlar
            .Where(r => System.Text.RegularExpressions.Regex.IsMatch(Hucre(r, "EksikKB"), "^KB\\d+(,KB\\d+)*$"))
            .Select(r => new { Hedef = Hucre(r, "Hedef") != "" ? Hucre(r, "Hedef") : Hucre(r, "Sunucu"), Ad = Hucre(r, "Sunucu"), KB = Hucre(r, "EksikKB") })
            .ToList();
        if (hedefler.Count == 0) { MessageBox.Show("Yama kurulacak sunucu yok.\r\nOnce TARA calistirin; yalnizca EksikKB sutunu dolu olan satirlara yama kurulur."); return; }
        bool buBilgisayar = hedefler.Any(h => BuBilgisayarMi(h.Hedef) || BuBilgisayarMi(h.Ad));

        string ozet = string.Join("\r\n", hedefler.Select(h => "  " + h.Ad + " (" + h.Hedef + ")  ->  " + h.KB));
        string mesaj = hedefler.Count + " sunucuya .NET guvenlik yamasi kurulacak:\r\n\r\n" + ozet +
            (buBilgisayar && cmbReboot.SelectedIndex != 0 ? "\r\n\r\nDIKKAT: Listede BU BILGISAYAR da var. Yeniden baslatma gerekirse bu bilgisayar da " +
                (cmbReboot.SelectedIndex == 1 ? "2 dakika icinde" : "planli saatte") + " yeniden baslar; acik islerinizi kaydedin." : "") +
            "\r\n\r\nKaynak: " + (msuKlasoru != "" ? msuKlasoru + " (.msu), " : "") +
            (chkKatalog.Checked ? "Microsoft Update Katalogu (.msu bu bilgisayara indirilir, imzasi dogrulanir)" : "Windows Update / WSUS") +
            "\r\nYeniden baslatma: " + RebootAciklama() +
            "\r\n\r\nDevam edilsin mi?";
        if (MessageBox.Show(mesaj, "Yama onayi", MessageBoxButtons.YesNo,
                cmbReboot.SelectedIndex == 1 ? MessageBoxIcon.Warning : MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

        string ps1 = BetikCikar("NemesIIS-Yama.ps1");
        var cmd = new StringBuilder();
        cmd.Append("[Console]::OutputEncoding=[Text.Encoding]::UTF8; $a=@{ CiktiKlasoru=" + Tirnak(ciktiKlasoru) + " }; ");
        cmd.Append("$a.Hedef=@(" + string.Join(",", hedefler.Select(h => Tirnak(h.Hedef + "=" + h.KB))) + "); ");
        if (msuKlasoru != "") cmd.Append("$a.YamaKlasoru=" + Tirnak(msuKlasoru) + "; ");
        if (cmbReboot.SelectedIndex == 1) cmd.Append("$a.YenidenBaslat=$true; ");
        if (cmbReboot.SelectedIndex == 2) cmd.Append("$a.YenidenBaslatSaat=" + Tirnak(dtSaat.Value.ToString("HH:mm")) + "; ");
        if (chkKatalog.Checked) cmd.Append("$a.KatalogdanIndir=$true; ");
        cmd.Append(KimlikKomutu());
        cmd.Append("& " + Tirnak(ps1) + " @a");

        txtLog.Clear();
        lblDurum.ForeColor = Color.DarkRed;
        lblDurum.Text = hedefler.Count + " sunucuya yama kuruluyor... Kurulum ve yeniden baslatma sunucuda yurur; pencere kapansa da devam eder.";
        foreach (var h in hedefler) yamaSon.Remove(h.Hedef);
        yamaSuruyor = true;
        int kH = Array.IndexOf(Kolonlar, "Hedef"), kA = Array.IndexOf(Kolonlar, "YamaAsamasi");
        foreach (DataGridViewRow r in grid.Rows)
            if (hedefler.Any(h => string.Equals(h.Hedef, Convert.ToString(r.Cells[kH].Value), StringComparison.OrdinalIgnoreCase)))
            { r.Cells[kA].Value = "sirada"; r.Cells[kA].Style.BackColor = Color.FromArgb(200, 225, 255); }
        bool hemen = cmbReboot.SelectedIndex == 1;
        PsCalistir(cmd.ToString(), Sifre(), ps1, delegate {
            yamaSuruyor = false;
            lblDurum.ForeColor = Color.DarkBlue;
            if (hemen)
            {
                lblDurum.Text = "Yama bitti; sunucular yeniden basliyor. 15-30 dk sonra TARA ile dogrulayin.";
                MessageBox.Show("Yama islemi bitti. Sonuclar tablodaki YamaAsamasi sutununda ve sonuc\\nemesiis-yama-*.csv dosyasinda.\r\n\r\n" +
                    "Sunucular yeniden baslatiliyor; acildiktan sonra TARA ile dogrulayin.", "Yama");
            }
            else
            {
                lblDurum.Text = "Yama bitti; durum yeniden taraniyor...";
                Tara();
            }
        }, "yama");
    }

    void Bitti(DateTime baslangic)
    {
        var son = new DirectoryInfo(ciktiKlasoru).GetFiles("nemesiis-*.json")
            .Where(f => f.LastWriteTime >= baslangic.AddSeconds(-5))
            .OrderByDescending(f => f.LastWriteTime).FirstOrDefault();
        if (son == null) { lblDurum.ForeColor = Color.Red; lblDurum.Text = "Sonuc dosyasi uretilmedi - alttaki gunluge bakin."; return; }

        var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
        object kok = js.DeserializeObject(File.ReadAllText(son.FullName, Encoding.UTF8));
        var satirlar = new List<Dictionary<string, object>>();
        if (kok is object[]) foreach (var o in (object[])kok) satirlar.Add((Dictionary<string, object>)o);
        else if (kok is Dictionary<string, object>) satirlar.Add((Dictionary<string, object>)kok);

        int acil = 0, eksik = 0, ok = 0;
        foreach (var d in satirlar)
        {
            var hucreler = Kolonlar.Select(k => d.ContainsKey(k) && d[k] != null ? d[k].ToString() : "").ToArray();
            int i = grid.Rows.Add(hucreler);
            string durum = hucreler[Array.IndexOf(Kolonlar, "Durum")];
            Color c = Color.FromArgb(220, 245, 220);
            if (durum.StartsWith("ACIL") || durum.Contains("LOGDA IZ")) { c = Color.FromArgb(255, 200, 200); acil++; }
            else if (durum.StartsWith("YAMA YOK") || durum.StartsWith("YAMA EKSIK") || durum.StartsWith("ULASILAMADI") || durum.StartsWith("ELLE") || durum.Contains("REBOOT")) { c = Color.FromArgb(255, 240, 190); eksik++; }
            else ok++;
            grid.Rows[i].DefaultCellStyle.BackColor = c;
        }
        int kH2 = Array.IndexOf(Kolonlar, "Hedef"), kA2 = Array.IndexOf(Kolonlar, "YamaAsamasi");
        foreach (DataGridViewRow r in grid.Rows)
        {
            string son2;
            if (yamaSon.TryGetValue(Convert.ToString(r.Cells[kH2].Value), out son2)) r.Cells[kA2].Value = son2;
        }
        grid.ClearSelection();   // secim yoksa "yama kur" eksik olanlarin hepsine uygulanir
        FiltreUygula();
        lblDurum.ForeColor = acil > 0 ? Color.Red : (eksik > 0 ? Color.DarkOrange : Color.DarkGreen);
        lblDurum.Text = string.Format("Bitti: {0} sunucu | ACIL: {1} | Eksik/kontrol: {2} | Tamam: {3}\r\n{4}",
            satirlar.Count, acil, eksik, ok, son.FullName.Replace(".json", ".csv"));
    }
}
