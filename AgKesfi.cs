// Ag kesfi sekmesi: IP blogunu tarar (ping + TCP 80/443/445/5985 + HTTP baslik), IIS'leri bulur,
// secilen makineleri guvenlik taramasi sekmesine gonderir.
// Yalnizca pasif yoklama yapar: baglanti dener ve "/" icin HTTP basliklarini okur. Istismar denemesi YOKTUR.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

partial class AnaForm
{
    TextBox txtAralik;
    Button btnKesfet, btnTumu, btnHicbiri, btnIis, btnGonder, btnGonderTara;
    CheckBox chkDnsAdi;
    DataGridView gridKesif;
    ProgressBar prgKesif;
    Label lblKesif;
    volatile bool kesifDur;
    bool kesifSuruyor;

    const int K_SEC = 0, K_IP = 1, K_AD = 2, K_PING = 3, K_80 = 4, K_443 = 5, K_445 = 6, K_WINRM = 7,
              K_SERVER = 8, K_ASPNET = 9, K_YORUM = 10;

    void KesifSekmesiKur(TabPage sayfa)
    {
        var ust = new Panel { Dock = DockStyle.Top, Height = 130 };

        var l1 = new Label { Left = 8, Top = 10, AutoSize = true,
            Text = "IP blogu (ornek: 192.168.1.0/24   veya  10.0.0.1-254   veya  10.0.0.5-10.0.1.20; virgulle birden fazla):" };
        txtAralik = new TextBox { Left = 8, Top = 30, Width = 520, Text = VarsayilanAralik() };
        btnKesfet = new Button { Text = "AGI KESFET", Left = 540, Top = 26, Width = 140, Height = 30, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
        btnKesfet.Click += delegate { if (kesifSuruyor) { kesifDur = true; btnKesfet.Text = "Durduruluyor..."; } else Kesfet(); };
        prgKesif = new ProgressBar { Left = 690, Top = 30, Width = 300, Height = 22 };
        lblKesif = new Label { Left = 8, Top = 60, Width = 1000, Height = 20, ForeColor = Color.DimGray,
            Text = "Ping ve 80/443/445/5985 portlari yoklanir; web portu aciksa sunucu basligindan IIS ve ASP.NET surumu okunur." };

        btnTumu = new Button { Text = "Tumunu sec", Left = 8, Top = 88, Width = 100 };
        btnHicbiri = new Button { Text = "Secimi kaldir", Left = 112, Top = 88, Width = 100 };
        btnIis = new Button { Text = "IIS olanlari sec", Left = 216, Top = 88, Width = 120 };
        chkDnsAdi = new CheckBox { Text = "Hedefe DNS adini yaz (onerilir)", Left = 345, Top = 92, AutoSize = true, Checked = true };
        btnGonder = new Button { Text = "Secilenleri listeye aktar", Left = 560, Top = 88, Width = 180 };
        btnGonderTara = new Button { Text = "Secilenleri HEMEN TARA", Left = 745, Top = 88, Width = 180, Font = new Font("Segoe UI", 9f, FontStyle.Bold) };

        btnTumu.Click += delegate { foreach (DataGridViewRow r in gridKesif.Rows) r.Cells[K_SEC].Value = true; };
        btnHicbiri.Click += delegate { foreach (DataGridViewRow r in gridKesif.Rows) r.Cells[K_SEC].Value = false; };
        btnIis.Click += delegate {
            foreach (DataGridViewRow r in gridKesif.Rows)
                r.Cells[K_SEC].Value = Convert.ToString(r.Cells[K_SERVER].Value).IndexOf("IIS", StringComparison.OrdinalIgnoreCase) >= 0;
        };
        btnGonder.Click += delegate { SecilenleriGonder(false); };
        btnGonderTara.Click += delegate { SecilenleriGonder(true); };

        ust.Controls.AddRange(new Control[] { l1, txtAralik, btnKesfet, prgKesif, lblKesif,
            btnTumu, btnHicbiri, btnIis, chkDnsAdi, btnGonder, btnGonderTara });

        gridKesif = new DataGridView {
            Dock = DockStyle.Fill, AllowUserToAddRows = false, RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect
        };
        gridKesif.Columns.Add(new DataGridViewCheckBoxColumn { Name = "Sec", HeaderText = "Sec" });
        foreach (var k in new[] { "IP", "Ad (DNS)", "Ping", "80", "443", "445 (SMB)", "5985 (WinRM)", "Web sunucusu", "ASP.NET", "Yorum" })
        {
            int i = gridKesif.Columns.Add(k, k);
            gridKesif.Columns[i].ReadOnly = true;
        }
        // IP kolonunu sayisal sirala
        gridKesif.SortCompare += (s, e) => {
            if (e.Column.Index != K_IP) return;
            e.SortResult = IpSayi(Convert.ToString(e.CellValue1)).CompareTo(IpSayi(Convert.ToString(e.CellValue2)));
            e.Handled = true;
        };

        sayfa.Controls.Add(gridKesif);
        sayfa.Controls.Add(ust);
    }

    // Bilerek bos sablon: kullanici kendi IP blogunu yazar (0.0.0.0 gecersiz oldugu icin yazmadan tarama baslamaz)
    static string VarsayilanAralik() { return "0.0.0.0/24"; }

    static uint IpSayi(string ip)
    {
        IPAddress a;
        if (!IPAddress.TryParse(ip, out a)) return 0;
        var b = a.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    static string IpYazi(uint n) { return string.Format("{0}.{1}.{2}.{3}", n >> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255); }

    // "192.168.1.0/24", "10.0.0.1-254", "10.0.0.5-10.0.1.20", "10.0.0.7" ; virgul/bosluk/satirla birden fazla
    internal static List<string> AralikCoz(string metin)
    {
        var sonuc = new List<string>();
        foreach (var parca0 in metin.Split(new[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string parca = parca0.Trim();
            uint bas, son;
            if (parca.Contains("/"))
            {
                var p = parca.Split('/');
                int on = int.Parse(p[1]);
                if (on < 16 || on > 32) throw new FormatException(parca + ": /16 ile /32 arasi olmali");
                uint ag = IpSayi(p[0]);
                if (ag == 0) throw new FormatException(parca + ": IP blogunu yazin (or. 192.168.1.0/24)");
                uint maske = on == 32 ? 0xFFFFFFFF : ~((1u << (32 - on)) - 1);
                bas = ag & maske; son = bas | ~maske;
                if (on <= 30) { bas++; son--; }   // ag ve yayin adresini atla
            }
            else if (parca.Contains("-"))
            {
                var p = parca.Split('-');
                bas = IpSayi(p[0]);
                if (bas == 0) throw new FormatException(parca + ": gecersiz IP");
                if (p[1].Contains(".")) son = IpSayi(p[1]);
                else son = (bas & 0xFFFFFF00) | uint.Parse(p[1]);
                if (son < bas) throw new FormatException(parca + ": bitis baslangictan kucuk");
            }
            else
            {
                bas = son = IpSayi(parca);
                if (bas == 0) throw new FormatException(parca + ": gecersiz IP");
            }
            for (uint n = bas; n <= son && n != 0; n++) { sonuc.Add(IpYazi(n)); if (n == 0xFFFFFFFF) break; }
        }
        return sonuc.Distinct().ToList();
    }

    void Kesfet()
    {
        List<string> ipler;
        try { ipler = AralikCoz(txtAralik.Text); }
        catch (Exception ex) { MessageBox.Show("IP blogu anlasilamadi: " + ex.Message); return; }
        if (ipler.Count == 0) { MessageBox.Show("IP blogu girin."); return; }
        if (ipler.Count > 4096 && MessageBox.Show(ipler.Count + " adres taranacak, uzun surebilir. Devam?", "Onay",
                MessageBoxButtons.YesNo) != DialogResult.Yes) return;

        gridKesif.Rows.Clear();
        prgKesif.Maximum = ipler.Count; prgKesif.Value = 0;
        kesifDur = false; kesifSuruyor = true;
        btnKesfet.Text = "DURDUR";
        lblKesif.ForeColor = Color.DarkBlue;
        lblKesif.Text = ipler.Count + " adres yoklaniyor...";
        DateTime t0 = DateTime.Now;

        // HTTPS basligini okumak icin sertifika denetimini (yalnizca bu islemde) atla; TLS 1.2'yi ac
        ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
        try { ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072 | (SecurityProtocolType)768; } catch { }
        ServicePointManager.DefaultConnectionLimit = 256;
        int minW, minIo; ThreadPool.GetMinThreads(out minW, out minIo);
        ThreadPool.SetMinThreads(Math.Max(minW, 128), Math.Max(minIo, 128));

        int biten = 0, canli = 0;
        var t = new Thread(delegate () {
            Parallel.ForEach(ipler, new ParallelOptions { MaxDegreeOfParallelism = 96 }, (ip, durum) => {
                if (kesifDur) { durum.Stop(); return; }
                string[] satir = null;
                try { satir = Yokla(ip); } catch { }
                int b = Interlocked.Increment(ref biten);
                if (satir != null) Interlocked.Increment(ref canli);
                BeginInvoke(new Action(delegate {
                    if (satir != null) SatirEkle(satir);
                    if (b <= prgKesif.Maximum) prgKesif.Value = b;
                    lblKesif.Text = string.Format("{0}/{1} yoklandi, {2} cihaz bulundu", b, ipler.Count, canli);
                }));
            });
            BeginInvoke(new Action(delegate {
                kesifSuruyor = false;
                btnKesfet.Text = "AGI KESFET";
                int iis = gridKesif.Rows.Cast<DataGridViewRow>().Count(r => Convert.ToString(r.Cells[K_SERVER].Value).Contains("IIS"));
                lblKesif.ForeColor = iis > 0 ? Color.DarkRed : Color.DarkGreen;
                lblKesif.Text = string.Format("{0}: {1} cihaz, {2} tanesinde IIS goruldu ({3:0} sn). Satirlari isaretleyip taramaya gonderin.",
                    kesifDur ? "Durduruldu" : "Bitti", canli, iis, (DateTime.Now - t0).TotalSeconds);
                gridKesif.Sort(gridKesif.Columns[K_IP], System.ComponentModel.ListSortDirection.Ascending);
            }));
        });
        t.IsBackground = true;
        t.Start();
    }

    void SatirEkle(string[] s)
    {
        int i = gridKesif.Rows.Add();
        var r = gridKesif.Rows[i];
        for (int k = 0; k < s.Length; k++) r.Cells[k + 1].Value = s[k];
        bool iis = s[K_SERVER - 1].IndexOf("IIS", StringComparison.OrdinalIgnoreCase) >= 0;
        r.Cells[K_SEC].Value = iis;
        if (iis) r.DefaultCellStyle.BackColor = Color.FromArgb(255, 225, 200);
        else if (s[K_WINRM - 1] == "acik") r.DefaultCellStyle.BackColor = Color.FromArgb(235, 240, 255);
    }

    // Bir IP'yi yoklar; hicbir yanit yoksa null doner.
    static string[] Yokla(string ip)
    {
        bool ping = false;
        try { using (var p = new Ping()) ping = p.Send(ip, 700).Status == IPStatus.Success; } catch { }

        bool p80 = PortAcik(ip, 80, 600), p443 = PortAcik(ip, 443, 600),
             p445 = PortAcik(ip, 445, 600), p5985 = PortAcik(ip, 5985, 600);
        if (!ping && !p80 && !p443 && !p445 && !p5985) return null;

        string ad = DnsAdi(ip);
        string server = "", aspnet = "";
        if (p80) WebBaslik("http://" + ip + "/", ref server, ref aspnet);
        if (p443 && (server == "" || aspnet == "")) WebBaslik("https://" + ip + "/", ref server, ref aspnet);

        string yorum = "";
        bool iis = server.IndexOf("IIS", StringComparison.OrdinalIgnoreCase) >= 0;
        if (iis)
        {
            yorum = "IIS - ONCELIKLI TARA";
            if (server.Contains("/8.5") || server.Contains("/8.0") || server.Contains("/7.")) yorum += " (eski Windows: 2012 ve oncesi)";
        }
        else if (aspnet != "") yorum = "ASP.NET basligi var";
        else if (p5985) yorum = "Windows (WinRM acik)";
        else if (p445) yorum = "Windows olabilir (SMB)";

        return new[] { ip, ad, ping ? "var" : "-", p80 ? "acik" : "-", p443 ? "acik" : "-",
                       p445 ? "acik" : "-", p5985 ? "acik" : "-", server, aspnet, yorum };
    }

    static bool PortAcik(string ip, int port, int ms)
    {
        var c = new TcpClient();
        try
        {
            var ar = c.BeginConnect(ip, port, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(ms)) return false;
            c.EndConnect(ar);
            return true;
        }
        catch { return false; }
        finally { try { c.Close(); } catch { } }
    }

    static string DnsAdi(string ip)
    {
        try
        {
            var ar = Dns.BeginGetHostEntry(ip, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(1500)) return "";
            var h = Dns.EndGetHostEntry(ar);
            return h.HostName == ip ? "" : h.HostName;
        }
        catch { return ""; }
    }

    static void WebBaslik(string url, ref string server, ref string aspnet)
    {
        HttpWebResponse yanit = null;
        try
        {
            var q = (HttpWebRequest)WebRequest.Create(url);
            q.Method = "GET"; q.Timeout = 3000; q.ReadWriteTimeout = 3000;
            q.AllowAutoRedirect = false; q.KeepAlive = false;
            q.UserAgent = "NemesIIS-Kesif";
            try { yanit = (HttpWebResponse)q.GetResponse(); }
            catch (WebException we) { yanit = we.Response as HttpWebResponse; }
            if (yanit == null) return;
            if (server == "") server = yanit.Headers["Server"] ?? "";
            if (aspnet == "")
            {
                var parcalar = new List<string>();
                var pb = yanit.Headers["X-Powered-By"];
                var av = yanit.Headers["X-AspNet-Version"];
                if (!string.IsNullOrEmpty(pb)) parcalar.Add(pb);
                if (!string.IsNullOrEmpty(av)) parcalar.Add("v" + av);
                aspnet = string.Join(" ", parcalar);
            }
        }
        catch { }
        finally { if (yanit != null) yanit.Close(); }
    }

    void SecilenleriGonder(bool hemen)
    {
        var hedefler = new List<string>();
        foreach (DataGridViewRow r in gridKesif.Rows)
        {
            if (!(r.Cells[K_SEC].Value is bool) || !(bool)r.Cells[K_SEC].Value) continue;
            string ad = Convert.ToString(r.Cells[K_AD].Value);
            string ip = Convert.ToString(r.Cells[K_IP].Value);
            hedefler.Add(chkDnsAdi.Checked && ad != "" ? ad : ip);
        }
        if (hedefler.Count == 0) { MessageBox.Show("Hic satir isaretlenmedi."); return; }
        TaramayaGonder(hedefler, hemen);
    }
}
