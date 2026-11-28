# OltaRadar

**Oltalama bağlantılarını tespit eden, gerekçelendiren ve analist için önceliklendiren karar destek sistemi.**

Geliştiren: Umay Hüma Çetin · C# · ML.NET · WPF · .NET Cryptography

---

## Ne problemi çözüyor?

Bir güvenlik ekibine her gün yüzlerce şüpheli bağlantı gelir. Her birine tek tek bakmak mümkün değildir. OltaRadar yalnızca "bu bağlantı oltalama mı?" sorusunu yanıtlamaz; analistin asıl sorusunu yanıtlar:

> **Önce hangisine bakmalıyım ve neden?**

## Nasıl çalışır?

```
                       ┌──► USOM listesi (499 bin kayıt) ──► kayıtlıysa: kesin tespit
                       │
Bağlantı (metin) ──────┼──► Özellik çıkarımı (352 alan adı özelliği) ──► ML.NET modeli ──► olasılık
                       │
                       └──► Kural motoru ──► gerekçeler + ikinci görüş
                                              │
            Olasılık × Kurum etkisi (kamu / finans / ticari) ──► Öncelik: KRİTİK · YÜKSEK · ORTA · İZLE · TEMİZ
                                              │
            Tahmin dili + güven düzeyi ──► "Kuvvetle muhtemel oltalama (%80–95) · Güven: Yüksek"
```

1. **Çevrim dışı analiz.** Sistem hiçbir bağlantıyı açmaz, sayfaya istek göndermez. Zararlı bir siteyi incelerken analistin kendisini riske atmaması için analiz tamamen bağlantının metni üzerinden yapılır.
2. **Ulusal zararlı bağlantı listesi.** Adres, USOM'un (Ulusal Siber Olaylara Müdahale Merkezi) zararlı bağlantı listesinde kayıtlıysa bu bir tahmin değil, kayıtlı bir tespittir ve en yüksek güvenle bildirilir. Liste çevrim dışı tutulur; yönetici güncel listeyi yükleyebilir.
3. **Model.** PhiUSIIL veri seti ve Türkiye verisiyle (USOM zararlı adresleri + popüler meşru siteler) eğitilmiş gradyan artırmalı karar ağaçları (FastTree). Model, listede henüz bulunmayan yeni adresleri yakalamak içindir.
4. **Kural motoru.** Modelden bağımsız çalışan, her bulguyu Türkçe açıklayan ikinci bir değerlendirme. Kurum taklidi, benzer yazım (`z1raat`, `garanfi`), punycode, IP adresi, `@` hilesi, riskli uzantı gibi göstergeleri arar.
5. **Çelişki tespiti.** Model ile kural motoru arasında büyük fark varsa sistem karar vermez; bağlantıyı analiste "çelişki" olarak bırakır.
6. **Etki ağırlığı.** e-Devlet, SGK, PTT gibi kamu kurumlarını ve bankaları taklit eden bağlantılar, aynı olasılıktaki diğer bağlantılardan daha yüksek önceliğe alınır.
7. **Eşik ödünleşimi.** Analist alarm eşiğini değiştirdiğinde, test verisine göre kaç oltalamanın kaçacağını ve kaç yanlış alarm geleceğini anında görür.

## Analiz yöntemi

**Tahmin dili.** Risk değerlendirmelerinde çıplak yüzde yerine anlamı sabit olasılık ifadeleri kullanılır. OltaRadar her sonucu iki ayrı boyutta verir: *olasılık* ve *güven düzeyi*. Ölçek, uluslararası risk değerlendirme uygulamalarındaki olasılık ölçeklerinden uyarlanmıştır.

| İfade | Aralık |
|---|---|
| Neredeyse kesin | %95–100 |
| Kuvvetle muhtemel | %80–95 |
| Muhtemel | %55–80 |
| Eşit ihtimalli | %45–55 |
| Muhtemel değil | %20–45 |
| Kuvvetle muhtemel değil | %5–20 |
| Neredeyse imkânsız | %0–5 |

Güven düzeyi olasılıktan bağımsızdır. İki bağımsız yöntem (model ve kural motoru) aynı sonuca varıyorsa ya da kesin bir gösterge (resmi alan adı, kurum taklidi) varsa *yüksek*, yöntemler çelişiyorsa *düşük* olur. Örnek çıktı: `Kuvvetle muhtemel oltalama (%80–95) · Güven: Yüksek`.

**Yakalanan teknikler.** Kurum adının alan adında kullanılması (`ziraat-giris.com`), harf benzetme (`z1raat`, `garanfi`), başka alfabeden harflerle yazma, yani homograf (Kiril `і` ile `zіraat`; punycode `xn--` biçimi de çözülür), resmi adresin alt alan adı olarak kullanılması (`www.turkiye.gov.tr.giris-yap.site`), sayıya çevrilerek gizlenmiş IP (`http://3232235777`), `@` hilesi, kısaltılmış bağlantılar, riskli uzantılar, iç içe yönlendirmeler, çalıştırılabilir dosyalar. Türkçe karakterli meşru alan adları (`şekerbank.com.tr`) yanlış alarm üretmez.

**Kampanya görünümü.** Yönetici panelindeki *Tehdit Özeti*, tehlikeli bağlantıları hedef aldıkları kuruma göre gruplar: kaç bağlantı, kaç farklı alan adı, ilk ve son görülme. Aynı kurumu hedefleyen çok sayıda alan adı, organize bir kampanyaya işaret eder.

**Bilgi paylaşımı.** Tespitler STIX 2.1 biçiminde (OASIS standardı; MISP, OpenCTI ve güvenlik duvarları doğrudan içe alır) ve TLP:AMBER paylaşım sınıflandırmasıyla dışa aktarılır. Güvenlik duvarı ve DNS filtresi için ayrıca alan adı engelleme listesi üretilir. Google, GitHub gibi ortak platformlar ve kurumların resmi adresleri bu listeye hiçbir zaman girmez; engellenirlerse tüm hizmet kesilir.

**Zararsızlaştırma.** Raporlarda ve toplu kontrol ekranında tehlikeli bağlantılar tıklanamaz biçimde gösterilir: `hxxps://kotu-site[.]xyz/giris`.

**KVKK.** Oltalama bağlantıları çoğu zaman kurbanın kişisel verisini taşır (`?tc=...&tel=...`). TC kimlik no (resmi doğrulama algoritmasıyla), telefon, e-posta, kart ve IBAN bilgileri kayda, rapora ve paylaşıma geçmeden maskelenir. Kişisel veri içeren adresler STIX'te tam adres olarak paylaşılmaz, yalnızca alan adı paylaşılır.

## Model performansı

Model yalnızca alan adından hesaplanan 352 özellik kullanır: adres yapısı, kurum taklidi göstergeleri, ana adın istatistikleri (uzunluk, sesli harf oranı, sessiz harf dizileri, rakam ve tire), 41 uzantı için itibar göstergesi, harf dağılımı ve harf ikilileri/üçlüleri (rastgele üretilmiş ya da yapay birleştirilmiş adları doğal adlardan ayırır), alt alan adı yapısı.

Eğitim verisi: PhiUSIIL (235.795) + Türkiye verisi (124.632: USOM zararlı adresleri, popüler meşru siteler, meşru Türk siteleri).

### İç doğrulama

| Ölçüm | Sonuç |
|---|---|
| %80 eğitim / %20 test, doğruluk | **%88,2** (AUC 0,93 · kesinlik %94,5 · duyarlılık %78,2) |
| Aynı testin yalnız PhiUSIIL kısmı | %87,0 |
| Aynı testin yalnız Türkiye kısmı | %90,6 |
| 5 katlı çapraz doğrulama, ortalama | **%88,5** |
| 5 katlı çapraz doğrulama, en düşük kat | %88,3 |

### Kilitli dış doğrulama

Bir modelin yalnızca eğitildiği veri setinde iyi olması yetmez. Bu yüzden geliştirmenin başında, hiç incelenmeyen ve eğitimde hiç kullanılmayan bir test kümesi ayrıldı ve kilitlendi (`data/dis_dogrulama.csv`). Eğitim verisiyle ortak hiçbir alan adı yoktur.

| Grup | Ölçülen | Sonuç |
|---|---|---|
| USOM zararlı bağlantıları (20.000, hiç görülmemiş) | yakalanan | **%87,1** |
| Popüler Türk siteleri (1.076) | yanlış alarm | **%1,4** |
| Tranco listesindeki Türk siteleri (99) | yanlış alarm | %1,0 |
| Dünyanın popüler siteleri (26.500) | yanlış alarm | %6,0 |

Bu sonuçlar USOM listesiyle eşleştirme olmadan, **yalnızca modelin** başarısıdır. Uygulamada listede kayıtlı adresler ayrıca kesin olarak yakalanır; model, listeye henüz girmemiş yeni adresler içindir.

### Geliştirme sırasında bulunan ve düzeltilen hatalar

| Bulgu | Etkisi | Çözüm |
|---|---|---|
| PhiUSIIL'de meşru adreslerin tamamı yolsuz HTTPS ana sayfa | Doğruluk sahte biçimde %99,6 | Yol, sorgu ve HTTPS modelden çıkarıldı |
| Meşru adreslerin %100'ü `www.` ile başlıyor | Sahte başarı | `www.` tüm alan adı özelliklerinden ayıklandı |
| Yalnız yabancı veriyle eğitilen model USOM'un %73'ünü yakalıyordu | Türk tehditlerinde zayıflık | Türkiye verisi eklendi: %87 |
| Türk verisi eklenince Türk sitelerinde yanlış alarm %18'e çıktı | Model "Türkçe ise zararlı" diye öğreniyordu | Meşru Türk siteleri eklendi ve ağırlıklandırıldı: %1,4 |

Yukarıdaki geliştirme ölçümleri gradyan artırmalı karar ağaçlarıyla yapılmıştır. Uygulamanın kendi ML.NET (FastTree) eğitimi Windows'ta (28.11.2026) şu sonuçları verdi: doğruluk **%88,5** (AUC 0,93; kesinlik %94,6), yalnız PhiUSIIL %87,2, yalnız Türkiye %91,1; kilitli USOM kümesinde yakalama **%87,4**, popüler Türk sitelerinde yanlış alarm **%1,3**, dünyanın popüler sitelerinde %6,0. Eğitim yaklaşık 2,5 dakika sürdü. Sonuçlar ilk eğitimden sonra yönetici panelinde görünür. Çapraz doğrulama ML.NET ile de tekrarlanabilir: `OltaRadar.Trainer` projesini `--capraz-dogrulama` bağımsız değişkeniyle çalıştırın.

## Proje yapısı

| Proje | Görevi |
|---|---|
| `OltaRadar.Core` | Bağlantı çözümleme, özellik çıkarımı, kurum taklidi ve homograf tespiti, USOM eşleştirmesi, kural motoru, önceliklendirme, tahmin dili, KVKK maskeleme, STIX 2.1 dışa aktarımı. Dış bağımlılığı yoktur. |
| `OltaRadar.ML` | ML.NET model tipleri, modeli yükleyip puanlayan sınıf, model raporu. |
| `OltaRadar.Trainer` | İsteğe bağlı konsol aracı: modeli yeniden eğitir ve sonuçları ayrıntılı yazdırır. Eğitim mantığı `OltaRadar.ML/ModelTrainer.cs` içindedir; uygulama da aynısını kullanır. |
| `OltaRadar.Security` | Şifreli ve zincirli denetim kaydı, yönetici anahtarı, giriş kilidi, girdi ve model bütünlüğü denetimi. Yalnızca .NET'in kendi kriptografi kütüphanelerini kullanır. |
| `OltaRadar.SecurityTests` | Güvenlik ve analiz testleri (82 test). |
| `OltaRadar.UiTests` | Arayüz duman testi: tüm pencereler ve sekmeler gerçekten yüklenip düzenlenir. |
| `OltaRadar.App` | WPF masaüstü uygulaması: bağlantı kontrolü, toplu kontrol ve gizli yönetici paneli. |
| `OltaRadar.Cli` | Modelsiz hızlı ön tarama için komut satırı aracı (USOM listesini de kullanır). |

## Çalıştırma (Windows)

Proje tamamen C# ile yazılmıştır. Gerekenler: Visual Studio 2022 (veya [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)).

1. `OltaRadar.sln` dosyasını Visual Studio'da açın.
2. **F5** (veya Ctrl+F5) ile başlatın. `OltaRadar.App` varsayılan başlangıç projesidir.

İlk açılışta uygulama yönetici şifresi ister, ardından koruma modelini kendi içinde eğitir (birkaç dakika). Sonraki açılışlarda doğrudan kontrol ekranı gelir.

Tüm veriler projeye dahildir (`data` klasörü); her dosyanın SHA-256 özeti koda sabitlenmiştir. Ayrıntılar için *Veri kaynakları* bölümüne bakın.

Toplu kontrol için `samples/ornek_baglantilar.txt` dosyasını yükleyebilirsiniz.

**İsteğe bağlı araçlar** (Çözüm Gezgini'nde projeye sağ tık → Hata Ayıklama → Yeni Örnek Başlat):

- `OltaRadar.Trainer`: modeli yeniden eğitir ve tüm sonuçları ayrıntılı yazdırır.
- `OltaRadar.SecurityTests`: güvenlik ve analiz testlerini çalıştırır.
- `OltaRadar.Cli`: modelsiz hızlı tarama.

## Güvenlik ve denetim kaydı

Kullanıcı yalnızca sade bir kontrol ekranı görür. Güvenlik katmanı arka planda çalışır ve arayüzde hiçbir yerde görünmez.

| Tehdit | Önlem |
|---|---|
| Zararlı bağlantıyı açma | Bağlantılar hiçbir zaman açılmaz, ağa istek gönderilmez; analiz tamamen çevrim dışıdır. |
| Kayıtları okuma | Her olay ayrı bir AES-256-GCM anahtarıyla şifrelenir; anahtar RSA-3072 (OAEP-SHA256) ortak anahtarına sarılır. Uygulama kayıt yazabilir ama okuyamaz. |
| Kayıt silme, ekleme, değiştirme | Her kayıt bir öncekinin SHA-256 özetini taşır. Zincir başı ayrıca kayıt defterinde yedeklenir. Tek kayıt, son kayıtlar veya tüm kayıt klasörü silinirse; içerik ya da zaman değiştirilirse yönetici panelinde uyarı çıkar. |
| Kayıtların sessizce yazılamaması | Yazılamayan olaylar sayılır, ilk başarılı yazımda kaydedilir ve koruma durumu "sınırlı" görünür. |
| Yönetici şifresini kırma | Özel anahtar PBKDF2-SHA256 (600.000 tur) ve AES-256 ile kilitlidir. Şifre en az 12 karakter; büyük-küçük harf, rakam ve özel karakter içermelidir. 5 hatalı denemede giriş kilitlenir; süre her kilitte ikiye katlanır. |
| Anahtarları silip yeniden kurulum yaparak yönetici olma | Kurulum işareti ve anahtar parmak izi kayıt defterinde tutulur. Anahtarlar silinir veya değiştirilirse uygulama açılmaz. |
| Alarm eşiğini elle değiştirerek uyarıları susturma | Ayarlar yönetici anahtarıyla imzalanır (RSA-PSS). İmzası geçersiz ayar dosyası yok sayılır, olay kaydedilir. |
| Model dosyasını değiştirme veya zararlı modelle değiştirme | Modelin SHA-256 özeti yönetici tarafından imzalanır. İmza model dosyası yüklenmeden önce doğrulanır; geçersizse model hiç yüklenmez. |
| Eğitim verisini zehirleme | Model eğitilmeden önce tüm veri dosyalarının SHA-256 özetleri doğrulanır. |
| USOM listesinden adres silerek bir bağlantıyı temiz gösterme | Projeyle gelen liste sabitlenmiş özetiyle, yöneticinin yüklediği güncel liste yönetici imzasıyla doğrulanır. İkisi de geçersizse liste kullanılmaz ve olay kaydedilir. |
| Kişisel veri sızıntısı (KVKK) | Bağlantılardaki TC kimlik no, telefon, e-posta, kart ve IBAN kayda, rapora ve paylaşıma geçmeden maskelenir. |
| Raporlardaki bağlantıya yanlışlıkla tıklama | Tehlikeli bağlantılar zararsızlaştırılır (`hxxp://ornek[.]com`). |
| Yanlış engelleme ile hizmet kesintisi | Ortak platformlar ve resmi adresler engelleme listesine ve STIX alan adı göstergelerine girmez. |
| Sahte görünen bağlantılar | Görünmez ve yön değiştiren Unicode karakterleri (ör. `abc\u202Egpj.exe`) temizlenir. |
| Kaynak tüketme | Bağlantı uzunluğu (2048), liste (10.000), dosya ve pano boyutu (20 MB) sınırlanır. |
| Raporla Excel'de kod çalıştırma | CSV raporlarında `=`, `+`, `-`, `@` ile başlayan hücreler etkisizleştirilir. |
| İki kopyanın zinciri bozması | Uygulamanın aynı anda tek kopyası çalışır. |
| Hata mesajlarıyla bilgi sızdırma | Beklenmeyen hatalar kullanıcıya teknik ayrıntı gösterilmeden şifreli kayda yazılır. |

**İlk açılış:** Uygulama yönetici şifresi belirlenmesini ister ve ilk modeli bu anahtarla onaylar. Şifre unutulursa kayıtlar okunamaz.

**Yönetici paneli:** Uygulama açıkken `Ctrl + Shift + Y`. Panelde denetim kayıtları ve zincir doğrulaması, alarm eşiği, model performansı ve onayı, şifre değişimi bulunur.

**Kayıtların yeri:** `C:\ProgramData\OltaRadar` (gizli klasör) ve yedek olarak `HKEY_CURRENT_USER\Software\OltaRadar`.

**Testler:** `OltaRadar.SecurityTests` projesi 82 testle şifrelemeyi, yedi farklı kayıt kurcalama senaryosunu, imza sahteciliğini, anahtar değiştirmeyi, kilitlemeyi, girdi temizliğini, saldırı tekniklerinin tespitini, tahmin dilini, KVKK maskelemeyi, STIX çıktısını, USOM eşleştirmesini ve veri dosyalarının bütünlüğünü sınar.

**Bilinçli olarak sıfırlamak:** `C:\ProgramData\OltaRadar` klasörünü ve `HKEY_CURRENT_USER\Software\OltaRadar` anahtarını silin; uygulama ilk kurulumla açılır.

### Kalan riskler

Hiçbir yazılım tek başına her saldırıyı engelleyemez. OltaRadar'ın bilinçli olarak sınırlarını bildiği noktalar:

- Uygulama normal kullanıcı yetkisiyle çalışır. Bilgisayarda yönetici yetkisi olan veya hem güvenlik klasörünü hem kayıt defterini birlikte silen biri her şeyi sıfırlayabilir. Bu durumda eski kayıtlar okunamaz ama yok olur; uygulama sıfırdan kurulmuş gibi açılır. Bunu tamamen önlemek için kayıtların ağdaki ayrı bir sunucuya gönderilmesi gerekir.
- Yönetici şifresinin gücü, özel anahtarın gücüdür. Anahtar dosyası kopyalanırsa şifre çevrim dışı denenebilir; bu yüzden şifre kuralları zorunludur.
- Uygulama dosyaları kod imzalama sertifikasıyla imzalanmamıştır.

## Sınırlılıklar

- **Yüksek doğruluk her zaman güvenilirlik demek değildir.** PhiUSIIL'de iki sızıntı bulundu:
  1. 134.850 meşru bağlantının tamamı yolu ve sorgusu olmayan HTTPS ana sayfalardır. Yol, sorgu ve HTTPS modele verildiğinde doğruluk %99,6'ya çıkıyor, ama model "yolu olan her bağlantı oltalamadır" diye öğreniyor ve `trendyol.com/sepet` gibi meşru bir adresi oltalama sayıyor.
  2. Meşru bağlantıların %100'ü `www.` ile başlıyor (oltalamada %41). Bu da modele verilirse sahte bir başarı üretir.

  Bu yüzden model yalnızca alan adından hesaplanan özelliklerle ve `www.` atılarak eğitilir (`UrlFeatureExtractor.ModelFeatureIndices`); yol ve sorgu göstergeleri yalnızca kural motorundadır. Bu kuralın bozulmadığı testlerle denetlenir.
- Analiz yalnızca bağlantı metnine dayanır. Alan adı kayıt tarihi, sertifika bilgisi veya sayfa içeriği bilinçli olarak kullanılmaz; bunlar bağlantıya erişim gerektirir.
- Kurum listesi elle hazırlanmıştır ve genişletilmeye açıktır (`BrandCatalog.cs`).
- `samples` klasöründeki şüpheli adresler eğitim amaçlı uydurma örneklerdir.

## Veri kaynakları

| Dosya | İçerik | Kaynak |
|---|---|---|
| `PhiUSIIL_Phishing_URL_Dataset.csv` | 235.795 bağlantı (100.945 oltalama, 134.850 meşru); yalnızca `URL` ve `label` sütunları | Prasad, A. & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning.* Computers & Security, 136, 103545. UCI Machine Learning Repository. |
| `usom_zararli_baglantilar.txt` | Yaklaşık 499 bin zararlı alan adı ve IP (alınma: 28.11.2026) | USOM / Siber Güvenlik Daire Başkanlığı, siberguvenlik.gov.tr kamuya açık liste (günlük güncellenen kamuya açık GitHub kopyası üzerinden alındı). |
| `turkiye_egitim.csv` | 60.000 USOM zararlı adresi + 62.061 popüler meşru site + 2.571 meşru Türk sitesi | USOM listesi; Tranco popüler siteler listesi (Le Pochat vd., NDSS 2019); eski Alexa ilk 1 milyon listesindeki `.tr` alan adları; Hipo üniversite alan adları listesi (Türkiye). |
| `dis_dogrulama.csv` | Kilitli dış doğrulama: 20.000 USOM adresi, 26.599 popüler site, 1.076 popüler Türk sitesi | Aynı kaynaklar; eğitim verisiyle hiçbir alan adı ortak değildir. |

Eğitim verisinde PhiUSIIL ile ortak olan alan adları dış veriden çıkarılmıştır. Meşru listelerde USOM'da bulunan adresler meşru kabul edilmemiştir.
