// Yeni surum bildirimi: GitHub'daki son yayinlanmis surumun numarasini okur.
// Hicbir veri gondermez (yalnizca herkese acik surum bilgisini ister); ag yoksa ya da yanit gelmezse sessizce vazgecer.
// Kapatmak icin %APPDATA%\NemesIIS\ayarlar.txt icinde: guncellemeKontrol=0
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Web.Script.Serialization;

static class Guncelleme
{
    public const string Depo = "bayramcantaskin/NemesIIS";
    public const string SurumlerSayfasi = "https://github.com/" + Depo + "/releases/latest";

    // Daha yeni bir surum varsa etiketini ("v1.2.0") dondurur; yoksa ya da ogrenilemezse null
    public static string YeniSurum(string mevcut)
    {
        try
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var q = (HttpWebRequest)WebRequest.Create("https://api.github.com/repos/" + Depo + "/releases/latest");
            q.UserAgent = "NemesIIS/" + mevcut;
            q.Accept = "application/vnd.github+json";
            q.Timeout = 8000;
            q.ReadWriteTimeout = 8000;
            q.Proxy = WebRequest.GetSystemWebProxy();
            q.Proxy.Credentials = CredentialCache.DefaultCredentials;   // kurumsal vekil sunucu (proxy) icin
            string metin;
            using (var y = q.GetResponse())
            using (var r = new StreamReader(y.GetResponseStream(), Encoding.UTF8)) metin = r.ReadToEnd();
            var d = new JavaScriptSerializer().DeserializeObject(metin) as Dictionary<string, object>;
            object etiket;
            if (d == null || !d.TryGetValue("tag_name", out etiket) || etiket == null) return null;
            string e = etiket.ToString();
            return DahaYeni(e, mevcut) ? e : null;
        }
        catch { return null; }
    }

    // "v1.2" / "1.2.0" gibi etiketleri karsilastirir; cozulemeyen etiket yeni sayilmaz
    public static bool DahaYeni(string etiket, string mevcut)
    {
        Version a = Coz(etiket), b = Coz(mevcut);
        return a != null && b != null && a > b;
    }

    static Version Coz(string s)
    {
        if (s == null) return null;
        s = s.Trim().TrimStart('v', 'V');
        while (s.Split('.').Length < 3) s += ".0";
        Version v;
        return Version.TryParse(s, out v) ? v : null;
    }
}
