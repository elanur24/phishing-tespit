# Phishing E-posta Tespit Aracı

`.eml` formatındaki e-postaları analiz ederek oltalama (phishing) belirtilerini tespit eden, **0–100 arası risk puanı** veren bir Python aracı. Yalnızca standart kütüphaneyi kullanır, kurulum gerektirmez.

## Hızlı başlangıç

```bash
# Tek dosya
python phishing_detector.py ornekler/phishing_paypal.eml

# Bir klasördeki tüm .eml dosyaları + HTML rapor
python phishing_detector.py ornekler/ --html rapor.html

# JSON çıktı (başka araçlara bağlamak için)
python phishing_detector.py ornekler/phishing_banka.eml --json

# Gönderen alan adının SPF/DMARC kayıtlarını DNS'ten de sorgula
pip install dnspython
python phishing_detector.py mail.eml --dns
```

Python 3.8 veya üzeri yeterli. Çıkış kodu: `0` düşük risk, `1` şüpheli, `2` yüksek risk (betiklerde/otomasyonda kullanılabilir).

## Kendi e-postanı nasıl .eml olarak alırsın?

| İstemci | Yol |
|---|---|
| **Gmail** | E-postayı aç → sağ üstteki ⋮ → *Orijinali göster* → *Orijinali indir* |
| **Outlook (web)** | ⋯ → *İndir* (veya *Görüntüle → İleti ayrıntılarını görüntüle*) |
| **Outlook (masaüstü)** | E-postayı masaüstüne sürükle-bırak (`.msg` verir; *Farklı kaydet* ile `.eml` seçilebilir) |
| **Thunderbird** | *Dosya → Farklı kaydet → Dosya* |

> Not: Gerçek phishing e-postalarını incelerken içindeki bağlantılara tıklamayın, ekleri açmayın. Araç e-postayı yalnızca metin olarak okur, hiçbir bağlantıyı açmaz.

## Neleri kontrol ediyor?

### 1. Kimlik doğrulama (SPF / DKIM / DMARC)
Alıcı sunucunun eklediği `Authentication-Results` başlığını okur.

| Kontrol | Ne anlama gelir? | Başarısızsa |
|---|---|---|
| **SPF** | Gönderen sunucu bu alan adı adına e-posta göndermeye yetkili mi? | fail +20, softfail +10 |
| **DKIM** | E-postanın dijital imzası geçerli mi, yolda değiştirilmiş mi? | fail +15, none +5 |
| **DMARC** | From'daki alan adı SPF/DKIM ile hizalı mı? | fail +25, none +5 |

Ayrıca DKIM imzasının gönderenle **aynı alana** ait olup olmadığına bakar. Saldırganlar kendi alan adlarıyla geçerli DKIM imzası atabilir (örnekteki banka e-postasında `dkim=pass` olmasına rağmen alan adı sahte).

### 2. Gönderen
- Görünen adda marka var ama alan adı markaya ait değil → `"PayPal Güvenlik" <x@baska-site.com>`
- Görünen ad içinde farklı bir e-posta adresi → `"destek@banka.com.tr" <saldirgan@mail.ru>`
- **Lookalike (benzer) alan adları**: `paypa1`, `arnazon` (rn→m), `g00gle`, `hepsiburda`
- **Punycode / homograf saldırısı**: `xn--garant-bbva-4zb.com` → `garantı-bbva.com` (noktasız ı)
- Reply-To'nun başka bir alana (özellikle Gmail/Hotmail gibi ücretsiz servislere) yönlendirmesi
- Return-Path uyuşmazlığı (düşük puan; bülten servislerinde normaldir)

### 3. Bağlantılar
- **Görünen metin ≠ gerçek hedef** (en güçlü işaretlerden biri): metin `paypal.com`, adres `verify-account.xyz`
- Alan adı yerine IP adresi (`http://45.133.1.20/...`), ondalık/hex IP hileleri
- URL kısaltıcılar (bit.ly, tinyurl...)
- `https://paypal.com@kotu-site.com` tarzı **@ hilesi**
- Şüpheli TLD'ler (.xyz, .top, .click, .zip ...)
- Marka adını alt alan adında saklama: `paypal.com.tr-giris.verify-account.xyz`
- Standart dışı port, `http` (şifresiz) bağlantı, `javascript:` / `data:` bağlantıları

Aynı sorun birden fazla bağlantıda görülürse puan **bir kez** eklenir; böylece çok bağlantılı meşru bültenler şişirilmiş puan almaz.

### 4. İçerik
Türkçe ve İngilizce ifade kalıpları (Türkçe karakterler normalize edilir, `İ/I` sorunu çözülmüştür):
- **Aciliyet / tehdit**: "acil", "24 saat", "askıya alınacak", "bloke", "suspended"…
- **Şifre / kimlik talebi**: "şifre", "doğrulayın", "TC kimlik", "kart bilgileri", "verify your"…
- **Yem**: "kazandınız", "ödül", "iade", "teslim edilemedi", "gift card"…
- E-posta içinde **HTML form** ve **şifre giriş alanı** (gerçek kurumlar bunu yapmaz)

### 5. Ekler
- **Çift uzantı**: `Fatura.pdf.exe`
- Çalıştırılabilir dosyalar: `.exe .scr .js .vbs .ps1 .hta .lnk .iso .one`…
- Makrolu Office belgeleri: `.docm .xlsm`…
- HTML/SVG ekler (sahte giriş sayfası taşıyabilir)
- Unicode **RLO** karakteriyle gizlenmiş uzantılar (`Fatura‮fdp.exe`)

## Puanlama

| Skor | Sonuç |
|---|---|
| 0–19 | 🟢 Düşük risk |
| 20–49 | 🟡 Şüpheli |
| 50–100 | 🔴 Yüksek risk (büyük olasılıkla phishing) |

Puan ağırlıkları kodun içinde her kontrolün yanında yazılıdır; kendi veri setine göre ayarlayabilirsin.

## Örnek dosyalar

`ornekler/` klasöründe test için üç e-posta var:

| Dosya | Açıklama | Beklenen |
|---|---|---|
| `guvenli_toplanti.eml` | SPF/DKIM/DMARC geçen normal şirket içi e-posta | 0/100 |
| `phishing_paypal.eml` | Lookalike alan adı, metin/adres uyuşmazlığı, IP linki, bit.ly, `.pdf.exe` eki | 100/100 |
| `phishing_banka.eml` | Banka taklidi, punycode alan adı, e-posta içinde şifre formu, HTML ek | 100/100 |

## Proje yapısı

```
phishing-tespit/
├── phishing_detector.py   # Aracın tamamı (tek dosya)
├── requirements.txt       # Yalnızca isteğe bağlı dnspython
├── README.md
├── ornek_rapor.html       # Örnek HTML rapor çıktısı
└── ornekler/              # Test e-postaları
```

Kod bölümleri: **Bilgi tabanı** (markalar, şüpheli TLD'ler, anahtar kelimeler) → **Yardımcı fonksiyonlar** (lookalike, punycode, alan adı ayrıştırma) → **HTMLExtractor** (bağlantı/form çıkarma) → **EmailAnalyzer** (5 kontrol grubu) → **Çıktı** (terminal, JSON, HTML).

## Bilinen sınırlamalar

- Sezgisel (kural tabanlı) bir araçtır, **kesin hüküm vermez**. Karar desteği olarak kullanılmalıdır.
- `Authentication-Results` başlığına güvenir. Saldırgan da kendi sahte başlığını ekleyebilir; araç bu yüzden **en üstteki** (alıcı sunucunun eklediği) başlığı okur.
- Bülten servisleri (Mailchimp vb.) bağlantıları izleme adreslerine yönlendirdiği için "metin ≠ hedef" kontrolü bazen yanlış alarm verebilir.
- Marka listesi sınırlıdır; `applebees.com` gibi masum alan adları "marka adı geçiyor" uyarısı alabilir. `BRANDS` sözlüğünü genişletebilirsin.
- Bağlantıların gittiği sayfalar ziyaret edilmez; ek dosyaların içi taranmaz.

## Geliştirme fikirleri

1. **VirusTotal / URLhaus / PhishTank API** entegrasyonu ile bağlantıları ve ek hash'lerini kara listelerde kontrol et
2. **Alan adı yaşı** (WHOIS): birkaç günlük alan adları çok şüphelidir
3. **Makine öğrenmesi**: kural puanlarını özellik olarak kullanıp bir sınıflandırıcı eğit (veri seti: Nazario phishing corpus, Enron/SpamAssassin meşru e-postaları)
4. **IMAP entegrasyonu**: gelen kutusunu otomatik tarayıp şüphelileri ayrı klasöre taşı
5. **Web arayüzü** (Flask/FastAPI): `.eml` sürükle-bırak ile analiz
6. **Tarayıcı / Outlook eklentisi**
7. Gerçek **DKIM imza doğrulama** (`dkimpy` kütüphanesi ile)
