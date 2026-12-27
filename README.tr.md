# powgate

[English](README.md) | **Türkçe**

[![CI](https://github.com/dizayn16/powgate/actions/workflows/ci.yml/badge.svg)](https://github.com/dizayn16/powgate/actions/workflows/ci.yml)

powgate, TLS'i sonlandıran ön proxy'niz (Caddy ya da Nginx) ile web uygulamanız
arasında çalışan, kendi sunucunuzda barındırdığınız bir reverse proxy'dir. Normal
trafikte tamamen şeffaftır: istekleri uygulamaya iletir (yalnızca API rotaları için
koyduğunuz hız sınırları ve [kaynak sınırları](#kaynak-sınırları) geçerlidir), çerez
koymaz, JavaScript çalıştırmaz. Trafik saldırıya benzemeye başladığında "saldırı
altında" modunu
kendiliğinden açar: tarayıcılar, istekleri uygulamaya ulaşmadan önce kısa bir
SHA-256 proof-of-work (iş kanıtı) bulmacası çözer. Trafik sakinleşince koruma yine
kendiliğinden kapanır.

<p align="center">
  <img src="docs/images/demo.gif" width="660" alt="Demonun kaydı. Üstte, sunucusuna ulaşan istekleri grafikle gösteren bir web sitesi: saniyede bir istek. Altta, yüz ağdan gelen bir saldırının başladığı terminal. Grafik saniyede 200 isteğe fırlar, tarayıcı yaklaşık bir saniye &quot;Just a moment…&quot; sayfasını gösterir ve site geri gelir. Terminal saniyede 200 bulmaca bildirirken grafik yeniden saniyede bir isteğe iner.">
</p>

Yüz ağ, powgate'in arkasındaki bir web sitesine saldırıyor. Koruma üçüncü saniyede
devreye giriyor: saldırganlar artık yalnızca bulmaca alıyor, ziyaretçinin tarayıcısı ise
bir bulmaca çözüp devam ediyor. [Kendiniz deneyin](#deneyin).

- **Saldırı olana kadar görünmez.** Koruma seviyesi 0'dayken powgate, `ratelimit`
  rotaları için tanımladığınız hız sınırları ile bağlantı, işlenmekte olan istek ve
  tünel sınırları dışında sıradan bir proxy'dir.
  [Bilinen bot listeleriniz](#bilinen-botlara-her-zaman-challenge-gösterin) varsa yalnızca
  onlardaki istemciler challenge görür.
- **Kendiliğinden devreye girer.** İstek hızı ya da uygulamanın döndürdüğü `404`
  yanıtlarının hızı bir eşiği aşınca koruma seviyesi hemen yükselir, sonra yavaşça
  (histerezisle) iner; kimsenin nöbet tutması gerekmez. İsterseniz korumayı çalışma
  sırasında elle açıp kapatabilirsiniz.
- **Hedefe yönelik.** İstek selini tek bir istemci ağı gönderiyorsa yalnızca o ağ
  challenge görür; başka kimse bir şey fark etmez. Koruma ancak yük birkaç ağa
  yayılmışsa herkesin önüne gelir.
- **Durumsuz.** Challenge'lar ve çerezler HMAC ile imzalanır; veritabanı ya da
  Redis yoktur. Birden çok instance için aynı gizli anahtar (ve senkronize saatler)
  yeterlidir.
- **Sınırlı kaynak kullanımı.** Tüm sayaçlar bellekte, boyutu sınırlı tablolarda
  tutulur; bağlantıların, işlenmekte olan isteklerin ve WebSocket tünellerinin sayısı
  da sınırlıdır.
- **Küçük ve denetlenebilir.** Kendi kodunda `unsafe` bulunmayan tek bir Rust
  binary'si ve bağımsız bir referans uygulamasından üretilen test vektörleriyle
  yazılı bir [protokol belgesi](docs/PROTOCOL.md).
- **Gizliliğe saygılı.** Tek bir zorunlu güvenlik çerezi; takip yok, üçüncü taraf
  isteği yok.

> **Durum: v0.4, deneysel.** powgate yeni bir proje ve henüz bağımsız bir güvenlik
> denetiminden geçmedi. Yapılandırma, protokol, `/status` çıktısı ve metrikler 1.0'dan
> önce değişebilir. Önce bir test (staging) sitesinde deneyin, sonra da kimseye challenge
> göstermeden [gerçek trafiğinizi izleyin](#önce-izleyin-sonra-koruyun).

## Deneyin

[Docker](https://docs.docker.com/get-started/get-docker/) ve Docker Compose ile, powgate'in
arkasındaki küçük bir web sitesine kendi bilgisayarınızda saldırabilirsiniz:

```sh
git clone https://github.com/dizayn16/powgate.git
cd powgate/examples/compose
docker compose up
```

<http://localhost:8080> adresini açın ve saldırıları aynı dizinde ikinci bir terminalden
başlatın:

```sh
docker compose run --rm flood   # tek istemci, saniyede 300 istek
docker compose run --rm swarm   # yüz ağ, her birinden saniyede iki istek
```

powgate ilk saldırıyı kaynağında durdurur ve siz hiçbir şey fark etmezsiniz. İkincisinde
koruma herkes için devreye girer: tarayıcınız bir bulmaca çözer, sonra sayfa kaldığı yerden
devam eder.

İlk açılışta yaklaşık 50 MB indirilir. Ne gördüğünüzü, korumayı terminalde ya da
Prometheus'ta nasıl izleyebileceğinizi [demonun README'si](examples/compose/README.md)
anlatır (İngilizce).

## İçindekiler

- [Deneyin](#deneyin)
- [Nasıl çalışır](#nasıl-çalışır)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Yapılandırma](#yapılandırma)
- [Yönetim ve loglar](#yönetim-ve-loglar)
- [Performans](#performans)
- [Tehdit modeli ve sınırlar](#tehdit-modeli-ve-sınırlar)
- [Gizlilik](#gizlilik)
- [Anubis ile karşılaştırma](#anubis-ile-karşılaştırma)
- [Yol haritası](#yol-haritası)
- [Katkı, güvenlik ve lisans](#katkı-güvenlik-ve-lisans)

## Nasıl çalışır

```text
ziyaretçi --HTTPS--> Caddy / Nginx --HTTP--> powgate --HTTP--> uygulama
                     (TLS)                      |
                                                v   ilk eşleşen satır karar verir
  /.powgate/ altındaki yollar ........... powgate yanıtlar (sayfa dosyaları, verify)
  "pass" rotası ......................... iletilir
  "ratelimit" rotası .................... IP bloğu sınırı içinde iletilir,
                                          aşılırsa 429
  geri kalan her şey (rota yok ya da "challenge" rotası):
    izin listesindeki istemci, seviye 0 . iletilir: powgate şeffaftır
    yeterli bitlik geçerli token ........ token ve IP bloğu sınırları içinde
                                          iletilir, aşılırsa 429
    geçerli token yok, sayfa gezinmesi .. 503 challenge sayfası (proof-of-work)
    geçerli token yok, diğer istekler ... 429 challenge_required
```

Adresi [bilinen bot listelerinizden](#bilinen-botlara-her-zaman-challenge-gösterin) birinde olan
bir istemci için seviye her zaman en az 1'dir.

Hangi satır karar verirse versin, iletilecek bir istek için bağlantı, işlenmekte olan
istek ve tünel sınırlarının altında yer olmalıdır; bu sınırlar izin listesindeki
istemcilere ve `pass` rotalarına da uygulanır (bkz.
[Kaynak sınırları](#kaynak-sınırları)).

### Koruma seviyeleri ve histerezis

powgate yalnızca korumanın etki edebileceği trafiği ölçer (hiçbir rotayla
eşleşmeyen ya da bir `challenge` rotasına düşen istekler): saniyedeki istek sayısını
ve uygulamanın saniyede döndürdüğü `404` yanıtlarını, kayan bir pencerede
(`adaptive.window`, varsayılan 10 saniye) ortalamasını alarak. Her seviyenin
eşikleri ve bir zorluğu vardır. Varsayılanlar:

| Seviye | Zorluk                          | Devreye girdiği nokta                      |
|--------|---------------------------------|--------------------------------------------|
| 0      | yok: hiçbir istek challenge görmez | –                                       |
| 1      | 16 bit (yaklaşık 65 bin hash)   | saniyede 200 istek ya da 30 upstream `404` |
| 2      | 20 bit (yaklaşık 1 milyon hash) | saniyede 800 istek                         |

- **Sel gönderen ağ tek başına durdurulur.** powgate her istemci grubunu (IPv4
  istemcilerde `/24`, IPv6 istemcilerde `/48`) ayrıca kendi başına da ölçer. Bir eşiğin
  dörtte birine ulaşan grup (`adaptive.source_share`; varsayılanlarla saniyede 50 istek
  ya da bir anda 500) tam da sınırı aşan istekten başlayarak kendine ait bir seviye
  alır. Yalnızca o grup challenge görür ve o andan sonra gönderdikleri herkesin
  seviyesine sayılmaz.
- **Hızlı yükselir:** Geri kalan trafik bir eşiğe ulaşınca herkesin seviyesi, bir
  sonraki saniyelik adımda (tick) doğrudan tetiklenen en yüksek seviyeye çıkar.
- **Yavaş iner:** Bir seviye, `cooldown` süresi (varsayılan 5 dakika) boyunca kesintisiz
  sakin kalınca bir kademe iner. Sakin olmak şu demek: tüm hızlar mevcut seviyenin
  eşiklerinin %70'inin (`hysteresis`) altında ve korumanın geri çevirdiği isteklerin
  hızı da o seviyenin en büyük eşiğinin %70'inin altında. Böylece koruma bir
  saldırıyı karşılarken seviye düşmez. Bir sonraki kademe için yeniden bir cooldown
  süresi beklenir.
- Çözülmüş challenge'lar sayılmaz; çözümleri tekrar göndermek seviyeyi düşürmez.
  `pass` ve `ratelimit` rotalarındaki trafik ile izin listesindeki istemcilerin trafiği
  hiç sayılmaz; webhook ya da API trafiğindeki ani artışlar sayfalarınızın önüne
  korumayı getirmez.
- Rotaların kendi, daha hassas seviyeleri olabilir. Bir istek, kendisini ilgilendiren
  zorlukların en büyüğünü karşılamalıdır.
- `off` modu hiç challenge göstermez, `auto` (varsayılan) seviyelere uyar, `always`
  her yerde en az seviye 1'i uygular. `observe`, `auto` modunun provasıdır: kimseye
  challenge göstermez, ama `auto` olsaydı kaç isteğin challenge göreceğini sayar. Mod
  çalışma sırasında değiştirilebilir.

Kuralların tamamı [docs/CONFIG.md](docs/CONFIG.md#adaptive) içinde (İngilizce).

### Challenge

1. Geçerli bir tokenı olmayan tarayıcı bir sayfa ister. powgate aynı adreste
   (yönlendirme olmadan) `503 Service Unavailable`, `Retry-After: 30` ve challenge'ı
   içeren küçük bir sayfayla yanıt verir.
2. Sayfadaki betik challenge'ı en fazla 4 Web Worker'da (Worker desteklenmiyorsa ana
   thread'de) çözer ve ilerlemeyi gösterir.
3. Çözümü `POST /.powgate/verify` adresine gönderir. powgate challenge'ı yeniden
   hesaplar, kontrol eder ve `Set-Cookie` başlığıyla `204` döner.
4. Sayfa yenilenir. İstek artık geçerli bir token taşır ve uygulamaya iletilir.

`bits` zorluğundaki bir challenge, her biri `bits − 2` bitlik 4 bağımsız bulmacadan
oluşur: `SHA-256(seed ‖ j ‖ nonce)` değeri `bits − 2` sıfır bitle başlayan bir nonce
bulmak. Ortalamada toplam `2^bits` hash gerekir; bu, `bits` bitlik tek bir bulmacayla
aynıdır. Ama toplam iş çok daha az dalgalanır: ortalamanın üç katını aşma olasılığı
yaklaşık %5'ten yaklaşık %0,2'ye düşer.

### Durumsuz ve bağlı tokenlar

powgate ziyaretçi başına durum tutmaz. Challenge tohumu (seed); bir zaman damgası,
zorluk, 16 rastgele bayt ve **istemci bağlamı** üzerinden hesaplanan bir HMAC'tir.
İstemci bağlamı; host, istemcinin IP bloğu (varsayılan olarak IPv4 için /24, IPv6
için /64) ve User-Agent'ının SHA-256 özetinden oluşur. powgate bir çözümü
doğrularken tohumu o anki istek için yeniden hesaplar. Bu yüzden bir çözüm yalnızca
verildiği bağlamda ve yalnızca tazeyken (varsayılan 5 dakika) geçerlidir.

Çerez `v1.<kid>.<exp>.<bits>.<mac>` biçiminde bir token taşır: bir son kullanma
zamanı (varsayılan olarak challenge verildikten 30 dakika sonra), zorluk ve istemci
bağlamını da kapsayan ama onu çereze yazmayan bir HMAC. Bu nedenle bir token başka
bir sitede, başka bir ağdan ya da farklı bir User-Agent ile işe yaramaz; mevcut
seviyeden daha az bite sahip bir token da yeni bir challenge'a yol açar. Ayrıntılar
[docs/PROTOCOL.md](docs/PROTOCOL.md) içinde (İngilizce).

## Hızlı başlangıç

### Kaynaktan derleme

Rust 1.89 veya daha yenisi gerekir ([rustup](https://rustup.rs/)).

```sh
git clone https://github.com/dizayn16/powgate.git
cd powgate
cargo build --release --locked
sudo install -m 0755 target/release/powgate /usr/local/bin/powgate
```

v0.1.0'dan itibaren her [sürümde](https://github.com/dizayn16/powgate/releases)
Linux x86_64 ve aarch64 (statik musl binary'leri) ile macOS arm64 için hazır
arşivler ve bir `SHA256SUMS` dosyası da bulunur. Bir arşivi
`sha256sum --check --ignore-missing SHA256SUMS` ile (macOS'ta
`shasum -a 256 -c <arşiv>.sha256` ile) doğrulayabilirsiniz. macOS binary'si
notarize edilmemiştir; tarayıcıyla indirdiyseniz karantina işaretini
`xattr -d com.apple.quarantine powgate` ile kaldırın.

### En küçük yapılandırma

```yaml
# config.yaml
upstream: "http://127.0.0.1:3000"   # uygulamanız (düz HTTP)
listen: "127.0.0.1:8080"            # ön proxy'nin bağlandığı adres (varsayılan)
admin_listen: "127.0.0.1:9090"      # yönetim API'si; ayarlanmazsa kapalı
```

Geri kalan her şeyin bir varsayılanı vardır: `auto` modu, yukarıdaki iki seviye ve
`127.0.0.1` ile `::1` adreslerini içeren `trusted_proxies`; bu da aynı makinede
çalışan bir ön proxy'ye uyar. Tüm anahtarlar
[config.example.yaml](config.example.yaml) dosyasında.

### Çalıştırma

powgate challenge'ları ve tokenları en az 32 baytlık bir gizli anahtarla imzalar.
Anahtarı bir kez üretin ve değiştirmeyin; böylece tokenlar yeniden başlatmalardan
sonra da geçerli kalır:

```sh
(umask 077 && openssl rand -base64 48 > powgate.secret)

POWGATE_SECRET="$(cat powgate.secret)" powgate --config config.yaml --check-config
POWGATE_SECRET="$(cat powgate.secret)" powgate --config config.yaml
```

İlk komut yalnızca kontrol eder: yapılandırmayı doğrular ve gizli anahtarı sunucunun
yükleyeceği şekilde yükler. Sorun yoksa `config.yaml: configuration OK (secret from
POWGATE_SECRET)` yazar ve 0 çıkış koduyla biter; sorun varsa ilk hatayı yazar ve 1
çıkış koduyla biter. Uyarılar, örneğin tek bir ziyaretçinin bile ulaşacağı kadar düşük
seviyeler, stderr'e yazılır ve çıkış kodunu değiştirmez. Yapılandırmayı her
değiştirdiğinizde ve her sürüm yükseltmesinden önce çalıştırın. İkinci komut powgate'i
başlatır.

Ortam değişkeni yerine yapılandırmadaki `secret_file` anahtarıyla bu dosyayı
gösterebilirsiniz; systemd gibi bir servis yöneticisiyle bu daha kullanışlıdır
(dosyayı yalnızca powgate'i çalıştıran kullanıcı okuyabilsin). Bu durumda dosya
yoksa ya da okunamıyorsa `--check-config` de hata verir. İkisi de yoksa powgate
açılışta rastgele bir anahtar üretir ve bir uyarı loglar; tokenlar o zaman her
yeniden başlatmada geçersiz olur.

Saldırı olmadan korumayı görmek için modu yönetim API'si üzerinden değiştirin:

```sh
curl -X PUT --data always http://127.0.0.1:9090/mode
curl -i -H 'Accept: text/html' http://127.0.0.1:8080/   # 503 ve challenge sayfası
curl -X PUT --data auto http://127.0.0.1:9090/mode
```

Tarayıcıda challenge sayfası bulmacaları çözer ve kendiliğinden yenilenir.

### Ön proxy

powgate TLS sonlandırmaz. Onu Caddy ya da Nginx'in arkasına koyun ve şunlardan emin
olun:

- proxy, orijinal `Host` başlığını iletmeli; `X-Forwarded-For`, `X-Forwarded-Proto`
  ve `X-Forwarded-Host` başlıklarını ayarlamalı;
- powgate ile HTTP/1.1 konuşmalı ve WebSocket upgrade isteklerini geçirmeli;
- **`trusted_proxies`, proxy'nin bağlandığı adresi içermeli.** powgate
  `X-Forwarded-*` başlıklarına yalnızca bu adreslerden gelirse inanır. Proxy'nin
  adresi listede yoksa her ziyaretçi proxy'nin kendisi gibi görünür ve hepsi tek bir
  IP bloğunu paylaşır: onun hız sınırlarını, işlenmekte olan istek ve tünel
  sınırlarını ve token bağını. Koruma seviyeleri için de tek bir istemci grubu
  sayılırlar: sitenin tamamı bir eşiğin dörtte birine (varsayılanlarla saniyede 50
  istek) ulaşır ulaşmaz herkes challenge görür; log da kendine ait bir seviye alan grup
  olarak proxy'nin ağını yazar. powgate bundan önce de uyarır: listede olmayan özel ya da
  loopback bir adres `X-Forwarded-For` gönderiyorsa bunu loga yazar, çünkü bu büyük
  olasılıkla proxy'nizdir. Liste gereğinden genişse istemciler adreslerini
  taklit edebilir; bir izin listesi (`allowlist`) varsa bu, korumayı tamamen aşmak
  demektir. Tek adresleri (`/32`, `/128`) tercih edin; bir ağın tamamına ancak oradan
  proxy'lerinizden başka hiçbir şey bağlanamıyorsa güvenin.

**Caddy**

```caddyfile
example.com {
	reverse_proxy 127.0.0.1:8080
}
```

Caddy'nin `reverse_proxy` yönergesi `Host` başlığını korur; `X-Forwarded-For`,
`X-Forwarded-Proto` ve `X-Forwarded-Host` başlıklarını kendisi ayarlar (istemcilerin
gönderdiği değerleri yok sayar), WebSocket upgrade isteklerini geçirir ve
server-sent events akışlarını bekletmeden iletir. `127.0.0.1` adresinden bağlanır;
bu adres varsayılan `trusted_proxies` listesinde zaten var.

**Nginx**

```nginx
# http {} bloğunda.
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';      # Connection başlığı yok: powgate ile keep-alive
}

upstream powgate {
    server 127.0.0.1:8080;
    keepalive 16;
}

server {
    listen 443 ssl;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    location / {
        proxy_pass http://powgate;
        proxy_http_version 1.1;

        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;

        # WebSocket upgrade istekleri.
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
    }
}
```

`$proxy_add_x_forwarded_for`, istemcinin adresini istemcinin gönderdiği listenin
sonuna ekler. powgate listeyi sağdan okur ve güvenilen bir proxy olmayan ilk
adreste durur; yani sahte bir başlık işe yaramaz. Uygulamanız server-sent events ya
da uzun süren başka yanıtlar kullanıyorsa `proxy_buffering off;` ekleyin ve
`proxy_read_timeout` değerini (varsayılan 60 saniye) yükseltin.

**Yalnızca HTTPS ile çalışan sitelerde** çereze `__Host-` önekiyle başlayan bir ad
verin, örneğin `cookie: { name: "__Host-powgate" }`. Tarayıcılar bu önekli bir çerezi
yalnızca `Secure` ise, yalnızca o host için (host-only) ve `Path=/` ile konmuşsa kabul
eder; böylece alan adınızın başka bir alt alan adı bu adla çerez yerleştiremez
(cookie tossing). Önek olmadan kardeş bir alt alan adı, bütün alan adı için `powgate`
adlı çerezler koyabilir. powgate bir istekte en fazla 8 token çerezine bakar; bu
yüzden yerleştirilmiş 8 ya da daha fazla çerez gerçek tokenı gizler ve ziyaretçi
tekrar tekrar challenge görür. Öneki yalnızca her istek powgate'e HTTPS üzerinden
geliyorsa (güvenilen bir proxy'den `X-Forwarded-Proto: https` ile) kullanın: düz
HTTP'de powgate çerezi `Secure` olmadan koyar, tarayıcı onu reddeder ve challenge
tekrarlanır.

### Proxy'nizin arkasında değil, yanında

Uygulamalarınız zaten bir Traefik, Caddy ya da Nginx'in arkasındaysa powgate bu proxy'nin
yanında da durabilir: proxy her isteği powgate'e sorar (`forwardAuth`, `forward_auth`,
`auth_request`) ve isteği uygulamaya kendisi iletir. Ziyaretçiler aynı challenge'ı görür.
Bu kurulum için powgate v0.3.0 veya daha yenisi gerekir.

Ancak powgate bu durumda yalnızca soruyu görür, sonrasında olanları görmez. `404` oranına
göre seviyeler, işlenmekte olan istekler ile WebSocket bağlantıları için üst sınırlar ve
yüklemeler için zaman aşımları yoktur. powgate'in çerezi ve bir ziyaretçinin uydurduğu
başlıklar, proxy bunları silmezse uygulamanıza ulaşır. Proxy'nin sormadığı istekler de
korunmaz. Bu yüzden seçme şansınız varsa powgate'i trafiğin geçtiği yolun üzerine koyun.

[docs/FORWARD-AUTH.md](docs/FORWARD-AUTH.md) (İngilizce) ikisini karşılaştırır ve her
proxy için eksiksiz bir kurulum verir. Bu kurulumu bütün olarak alın: burada proxy'nin
yapılandırması da kapının bir parçasıdır. [`examples/forward-auth`](examples/forward-auth)
denemek için Docker Compose ile daha küçük kurulumlar içerir.

### Önce izleyin, sonra koruyun

Varsayılan eşiklerin sitenize uyup uymadığını yalnızca kendi trafiğiniz gösterebilir. Bu
yüzden canlıya bir provayla geçin:

```yaml
mode: observe
```

Bu modda powgate, challenge göstermek dışında `auto` modunda yaptığı her şeyi yapar:
`auto` modunun geri çevireceği istekleri de iletir, yalnızca sayar. Böylece ne
ziyaretçileriniz ne de uygulamanız korumayı fark eder. `ratelimit` rotalarının hız
sınırları ve [kaynak sınırları](#kaynak-sınırları) her modda olduğu gibi çalışır. Bunların
dışında koruma yoktur: bir istek seli, `off` modunda olduğu gibi uygulamaya ulaşır.

En yoğun saatleriniz, bülten gönderimleriniz, yedeklemeler, izleme sistemleri ve arama
motoru botları da kapsansın diye en az bir hafta böyle çalıştırın. Sonra üç şeye bakın:

1. **Ne kadarı geri çevrilecekti?** Başlangıçtan bu yana biriken sayıyı
   [`/status`](#yönetim-apisi) içinde `would_refuse`, [`/metrics`](#metrikler) içinde
   `powgate_would_refuse_total` gösterir. Saldırısız geçen bir haftanın sonunda 0
   olmalıdır; ancak şimdiden [bilinen bot listeleriniz](#bilinen-botlara-her-zaman-challenge-gösterin)
   varsa onlardaki istemcilerin istekleri de sayılır. Bu sayı bir üst sınırdır: koruma
   açıkken bir ziyaretçi challenge'ı bir kez çözer ve 30 dakika boyunca token taşır;
   provada ise istediği her şey sayılır. (Tek istisna, `not_found_per_sec` dışında eşiği
   olmayan seviyelerdir: koruma açıkken bunlar daha fazlasını geri çevirebilir.)
2. **Kimin istekleriydi?** Sayı 0 değilse loga bakın. Log, tek başına challenge görecek
   istemci ağlarını (saniyede en fazla üçünü) ve herkesin seviyesindeki her değişikliği
   yazar, ama listelerdeki istemcileri yazmaz:

   ```text
   mode observe, nothing is challenged: global: 1 client group would get a protection level of its own: 203.0.113.0/24 (level 1, 61.2 requests/s, 0.0 upstream 404s/s)
   mode observe, nothing is challenged: global protection level would rise from 0 to 1 (16 bits): 214.0 requests/s, 0.3 upstream 404s/s, 0.0 gated/s
   ```

   Ofisiniz ya da izleme sisteminiz gibi tanıdığınız bir ağı `allowlist` listesine, ön
   proxy'nizin adresini `trusted_proxies` listesine ekleyin. Sıradan ziyaretçilerse
   eşikleri yükseltin. Bir saldırıysa, koruma zaten bunun için var.
3. **Olağan en yoğun trafiğiniz ne kadar?** Yoğun bir saatte `/status` içindeki `global`
   nesnesinin `rps` değerine ya da Prometheus'ta
   `max_over_time(powgate_engine_rate{engine="global",kind="requests",scope="total"}[7d])`
   sonucuna bakın. Seviye 1'in `rps` değeri bunun en az iki katı olmalıdır.

Ardından `mode: auto` yazıp powgate'i yeniden başlatın. Modu yeniden başlatmadan da
değiştirebilirsiniz; ama dosyada da değiştirin, yoksa bir sonraki başlatma yeni bir prova
olur:

```sh
curl -X PUT --data auto http://127.0.0.1:9090/mode
```

Provanın tam olarak ne yaptığını ve neyi gösteremeyeceğini
[docs/CONFIG.md](docs/CONFIG.md#mode-observe) anlatır (İngilizce).

### Bilinen botlara her zaman challenge gösterin

Ortalık sakinken powgate kimseye challenge göstermez. Bu yüzden güvenlik açığı arayan ya da
parola deneyen bir bot, az istek gönderiyorsa uygulamanıza ulaşır. Bu tür botların kullandığı
bilinen adreslerin herkese açık listeleri vardır. powgate böyle listeleri dosyalardan okur ve
listedeki istemcilere, koruma başka hiç kimse için devrede değilken bile challenge gösterir:

```yaml
suspects:
  lists:
    - { name: known-bots, file: /etc/powgate/lists/known-bots.txt }
```

Kimse engellenmez, çünkü adresler el değiştirir ve bir adresi birçok kişi paylaşabilir: adresi
listede olan bir ziyaretçi tek bir bulmaca çözer ve devam eder. API istemcileri, webhook'lar ve
RSS okuyucular ise bulmaca çözemez; onlar için bir rota ya da `allowlist` içinde bir kayıt
gerekebilir. powgate listeleri kendisi indirmez, bunu küçük bir cron işi yapar.
[docs/SUSPECT-LISTS.md](docs/SUSPECT-LISTS.md) (İngilizce) bunun için bir betik içerir; listelerin
neye yaradığını, botların dışında kimleri etkilediğini ve kimseye challenge göstermeden nasıl
deneneceğini anlatır. Listeler için powgate v0.4.0 veya daha yenisi gerekir.

### Uygulamaya ne ulaşır

powgate isteğin yöntemini (method), hedefini ve gövdesini değiştirmeden iletir (yollar
hiçbir zaman yeniden yazılmaz), upstream ile HTTP/1.1 konuşur ve yanıtları
bekletmeden (buffering olmadan) aktarır. Şu başlıkları değiştirir:

- `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` ve `X-Real-IP`
  (belirlediği istemci adresi) başlıklarını kendisi ayarlar. İstemcinin gönderdiği
  değerleri yalnızca güvenilen bir proxy'den gelirse dikkate alır.
- `Expect`, `X-Original-URL`, `X-Rewrite-URL` ve `Forwarded` başlıklarını her zaman
  siler.
- Güvenilen proxy olmayan bağlantılardan gelen isteklerde diğer bütün
  `X-Forwarded-*` başlıklarını, bütün `X-Original-*` başlıklarını, `X-Host`
  başlığını ve `True-Client-IP` ile `CF-Connecting-IP` gibi istemci IP başlıklarını
  da siler. Güvenilen bir proxy'den gelenler iletilir. Uygulamanız kimlik doğrulayan
  bir proxy'nin kimlik başlıklarına güveniyorsa, örneğin oauth2-proxy'nin
  `X-Forwarded-User` ya da `X-Forwarded-Email` başlığına, bu önemlidir: bu
  başlıkları yalnızca `trusted_proxies` listesindeki bir bağlantı gönderebilir.
- Kendi çerezini ve hop-by-hop başlıklarını (`Connection`, `Keep-Alive`,
  `Transfer-Encoding`, `Upgrade` ve diğerleri) siler.
- Bütün bu adların `X_Original_URL` ve `X.Forwarded.User` gibi başka yazımlarını da,
  kimden gelirse gelsin, siler. Başlıkları CGI değişkenleri olarak alan uygulamalar
  (PHP, WSGI, Rack ve diğerleri) bunları asıl adlardan ayırt edemez. Bu yüzden ön
  proxy'niz bu başlıklardan birini koyuyorsa adını `-` ile yazın. İçinde böyle
  karakterler olan diğer adlar, örneğin `X_Request_Id`, olduğu gibi iletilir.

WebSocket upgrade istekleri HTTP/1.1 üzerinden çalışır. `h2c` upgrade teklifleri
reddedilir: istek upstream'e düz bir HTTP/1.1 isteği olarak gider, çünkü bir
tünelden geçen HTTP/2, korumanın hiç görmediği istekler taşırdı. `OPTIONS *` ve
`CONNECT` istekleri `400`, 8 KiB'tan uzun yollar `414` (sorgu sayılmaz), 64 KiB'tan
büyük ya da 100'den fazla başlık satırı içeren istek başlıkları `431` alır.

### Docker

Her sürüm, GitHub Container Registry'de `linux/amd64` ve `linux/arm64` için bir
konteyner imajı olarak da yayımlanır:

```sh
docker pull ghcr.io/dizayn16/powgate:0.4.0
```

İmajda [GitHub sürümündeki](https://github.com/dizayn16/powgate/releases) statik
binary'lerin aynısı vardır: Sürümün `SHA256SUMS` dosyasıyla doğrulanıp imaja
kopyalanırlar, yeniden derlenmezler. Taban distroless'tır (shell yok); `LICENSE` ve
`config.example.yaml` dosyaları `/usr/share/doc/powgate/` altındadır. İmaj root
olmayan 65532 kullanıcısıyla çalışır, 8080 portunu açar ve yapılandırmayı
`/etc/powgate/config.yaml` dosyasından okur. Her sürüm kendi sürüm numarasıyla
(`0.4.0`) ve minör sürümüyle (`0.4`) etiketlenir, en yeni sürüm ayrıca `latest`
etiketini alır; ön sürümler (pre-release) yalnızca kendi sürüm numarasını alır. Her
imajın, onu oluşturan bu depodaki iş akışı çalıştırmasını (workflow run) belirten
imzalı bir köken kaydı (provenance attestation) vardır; bunu
[GitHub CLI](https://cli.github.com/) ile doğrulayabilirsiniz:

```sh
gh attestation verify oci://ghcr.io/dizayn16/powgate:0.4.0 --repo dizayn16/powgate
```

İmajı kaynaktan kendiniz derlemek isterseniz [Dockerfile](Dockerfile) dosyasını
kullanın ve aşağıda `ghcr.io/dizayn16/powgate:0.4.0` yerine `powgate` yazın:

```sh
docker build -t powgate .
```

Konteyner için yapılandırma yukarıdakinden farklıdır:

```yaml
listen: "0.0.0.0:8080"              # konteynerde zorunlu
upstream: "http://app:3000"         # uygulama konteyneri; 127.0.0.1 değil
admin_listen: "127.0.0.1:9090"      # konteynerin kendi loopback adresi
trusted_proxies: ["172.18.0.1/32"]  # yalnızca ön proxy'nin adresi; aşağıya bakın
```

```sh
docker network create mynet   # bir kez; uygulama konteyneri de bu ağda çalışsın
(umask 077 && printf 'POWGATE_SECRET=%s\n' "$(openssl rand -base64 48)" > powgate.env)

docker run -d --name powgate --restart unless-stopped \
  --network mynet \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/config.yaml:/etc/powgate/config.yaml:ro" \
  --env-file powgate.env \
  ghcr.io/dizayn16/powgate:0.4.0
```

- **`listen` değeri `0.0.0.0:8080` olmalı.** Varsayılan `127.0.0.1:8080` yalnızca
  konteynerin içinden gelen bağlantıları kabul eder.
- **`upstream`**, uygulamayı konteynerin içinden görüldüğü haliyle göstermeli;
  örneğin ortak ağdaki (yukarıda `mynet`) konteyner adıyla. `127.0.0.1`, powgate
  konteynerinin kendisidir.
- **`trusted_proxies` yalnızca ön proxy'nin tek adresi olmalı** (bir `/32`); **asla
  ağın `/16` gibi bütün bir alt ağı (subnet) değil.** Aksi halde o ağdaki her
  konteyner powgate'e doğrudan bağlanıp sahte bir `X-Forwarded-For` gönderebilir; bir
  izin listesi (`allowlist`) varsa bu, korumayı tamamen aşmak demektir. Konteynerin
  içinden bakıldığında ön proxy `127.0.0.1` adresinden bağlanmaz: host üzerindeki bir
  proxy genellikle Docker ağının gateway adresinden (yukarıdaki `172.18.0.1` bir
  örnektir), bir proxy konteyneri ise ortak ağdaki kendi adresinden gelir.
  `docker network inspect mynet` ikisini de gösterir. Bir konteynerin adresi yeniden
  oluşturulunca değişebilir ve eski adres başka bir konteynere geçebilir; bu yüzden
  proxy konteynerine sabit bir adres verin. Sonucu kontrol etmek için uygulamanıza
  gelen `X-Real-IP` başlığına bakın: Bir Docker adresi değil, ziyaretçinin adresi
  olmalı.
- **Yönetim API'si:** `admin_listen` bir loopback adresi olmak zorunda olduğundan
  API'ye yalnızca konteynerin ağ ad alanının (network namespace) içinden ulaşılır;
  imajda da shell ya da `curl` yoktur. Aynı ağ ad alanını paylaşan yardımcı bir
  konteyner kullanın, örneğin
  `docker run --rm --network container:powgate curlimages/curl -s http://127.0.0.1:9090/status`.
- **Metrikler ve sağlık kontrolleri:** `metrics_listen: "0.0.0.0:9091"` ile ağdaki diğer
  konteynerler `/metrics` ve `/healthz` uçlarını (ve yalnızca bunları)
  `http://powgate:9091` adresinden okuyabilir. Bu portu `-p` ile dışarı açmayın; bkz.
  [Metrikler](#metrikler).
- `POWGATE_SECRET` yerine `secret_file` kullanacaksanız, bağladığınız (mount)
  dosyayı 65532 UID'li kullanıcı okuyabilmelidir.

## Yapılandırma

Başvuru belgesi [docs/CONFIG.md](docs/CONFIG.md) (İngilizce);
[config.example.yaml](config.example.yaml) tüm anahtarları varsayılanlarıyla
listeler. Bilinmeyen anahtarlar hata verir; bir yazım hatası sessizce varsayılana
dönüşmez.

| Anahtar                              | Neyi belirler                                                  |
|--------------------------------------|----------------------------------------------------------------|
| `listen`, `upstream`, `admin_listen` | powgate'in nerede dinlediğini ve hangi uygulamayı koruduğunu   |
| `forward_auth`                       | `upstream` yerine: her isteği [hangi ön proxy'nin](docs/FORWARD-AUTH.md) ve nerede soracağını |
| `metrics_listen`                     | yalnızca `/metrics` ve `/healthz` sunan, isteğe bağlı bir dinleme adresini |
| `trusted_proxies`                    | `X-Forwarded-*` başlıklarına kimden gelirse inanılacağını      |
| `secret_file`                        | HMAC anahtarını (`POWGATE_SECRET` önceliklidir)                |
| `mode`                               | `off`, `observe`, `auto` ya da `always`                        |
| `adaptive`                           | pencere, cooldown, histerezis, seviyeler (zorluk, eşikler) ve tek bir istemci grubunun bir eşiğin ne kadarına ulaşınca yalnız kendisinin challenge göreceği |
| `routes`                             | hangi yollarda ne yapılacağını                                 |
| `path_normalization`                 | uygulamanın yönlendirmeden önce yoldan attığı önekleri (front controller'lar) |
| `limits`                             | token başına, IP bloğu başına ve doğrulama için hız sınırlarını; bağlantı, işlenmekte olan istek ve tünel sınırlarını |
| `cookie`, `challenge`                | çerez adını, token ömrünü, IP bloğu boyutlarını, challenge ömrünü |
| `allowlist`                          | hiç challenge görmeyecek istemci ağlarını                      |
| `suspects`                           | istemcileri her zaman challenge görecek [ağ listelerinin](docs/SUSPECT-LISTS.md) dosyalarını |
| `timeouts`                           | istek başlığı, upstream ilerlemesi, boştaki bağlantılar, tıkanan yazmalar ve boştaki tüneller için zaman aşımlarını |

Hiçbir rotayla eşleşmeyen istekler korunur. Yol önekine göre sırayla denenen
rotalar bunu değiştirir:

```yaml
routes:
  # Başka sunucuların ya da siteler arası form POST'larının çağırdığı yollar: challenge yok.
  - { prefix: "/webhooks/", action: pass }
  - { prefix: "/oauth/callback", action: pass }
  - { prefix: "/payments/notify", action: pass }
  # Uygulamaların ve betiklerin kullandığı API: challenge yerine IP bloğu başına sınır.
  - { prefix: "/api/", action: ratelimit, per_ip_rps: 20, burst: 40 }
  # Pahalı bir sayfa: kendi, daha hassas seviyeleri.
  - prefix: "/search"
    action: challenge
    adaptive:
      levels:
        - { bits: 16, rps: 30 }
```

- **Webhook'lar, OAuth ve ödeme callback'leri için `pass` kullanın.** Başka
  sunucuların yaptığı istekler (webhook'lar, ödeme bildirimleri) JavaScript
  çalıştıramaz. Tarayıcılar da `SameSite=Lax` token çerezini siteler arası POST
  isteklerinde göndermez; OAuth ya da OpenID Connect `form_post` yanıtları, SAML
  assertion'ları ya da bankanın 3-D Secure dönüşü bu türden isteklerdir. Saldırı
  sırasında bunların hepsi reddedilirdi. `pass` öneklerini dar tutun ve bu
  istekleri uygulamanın doğrulamasını sağlayın (örneğin imza kontrolüyle): `pass`
  trafiği hız sınırına tabi değildir ve koruma seviyelerinde sayılmaz; yalnızca
  [kaynak sınırları](#kaynak-sınırları) uygulanır.
- **API'ler için `ratelimit` kullanın** (uygulamaların, betiklerin ve
  entegrasyonların çağırdığı uç noktalar). Bu istekler IP bloğu başına bir sınıra
  (`per_ip_rps`, `burst`) tabidir ve sınır aşılınca `429` alır, ama hiçbir zaman
  challenge görmez; koruma seviyesini de etkilemez.
- **Önekler eyleme göre farklı çalışır.** Bir `pass` öneki yolun bütün
  segmentleriyle eşleşir: `/oauth/callback`, sorgusu ne olursa olsun callback'in
  kendisiyle ve `/oauth/callback/x` ile eşleşir, ama `/oauth/callback-x` ile
  eşleşmez; sonundaki eğik çizgiyle `/webhooks/` ise yalnızca altındaki yollarla
  eşleşir. Bir `ratelimit` ya da `challenge` öneki, bilerek geniş tutulmuş düz bir
  metin önekidir: `/search`, `/searchable` yolunu da kapsar; `/` ile biten bir önek
  dizinin eğik çizgisiz adını da kapsar (`/api/`, `/api` yolunu da kapsar).
  `ratelimit` öneklerini `/` ile bitirin: bu rotalar hiçbir zaman challenge
  göstermez; `/api` öneki `/api-admin` yolunu da korumanın dışına alırdı.
- `allowlist`, hiç challenge görmeyecek istemci ağlarını alır; örneğin izleme
  sisteminiz, ofisiniz ya da bir arama motorunun yayımladığı adres aralıkları. Bu
  ağların istekleri hiçbir koruma seviyesine sayılmaz. `ratelimit` rotaları ve kaynak
  sınırları bunlara da uygulanır.

**Bir yol nasıl eşleşir.** Uygulamalar, hangi yazımların aynı yolu gösterdiği
konusunda farklı davranır; bu yüzden iki tür rota farklı eşleşir:

- `ratelimit` ve `challenge` rotaları **normalleştirilmiş** yolla eşleşir: kodlanmış
  karakterler (escape) çözülür, harfler büyük/küçük ayrımı yapılmadan karşılaştırılır,
  `\` işareti `/` olarak okunur, yol parametreleri (`;v=1`) atılır, art arda gelen
  eğik çizgiler birleştirilir ve nokta segmentleri çözülür. Çift kodlanmış yazımlar
  da eşleşir; Windows'un adlarda yok saydığı kısımlar da öyle: sondaki nokta ve
  boşluklar, baştaki boşluklar ve `::$DATA` gibi NTFS akış (stream) ekleri. Yani
  `/API/x`, `//api/x`, `/%61pi/x`, `/x/../api/x`, `/%2561pi/x`, `/api./x`,
  `/%20api/x` ve `/api::$DATA/x` yollarının hepsi `/api/` rotasına düşer: korunan bir
  yolun bilinen başka yazımları rotasından kaçamaz. Hâlâ kaçabilen birkaç yazım
  [Tehdit modeli](#tehdit-modeli-ve-sınırlar) bölümünde listelenmiştir.
- **Front controller'lar.** Bir front controller arkasında çalışan PHP uygulamaları
  (nginx `try_files ... /index.php` ile Symfony ya da Laravel) `/index.php/admin/x`
  yolunu `/admin/x` olarak sunar. Bu yüzden `ratelimit` ve `challenge` rotaları,
  baştaki bir `path_normalization.strip_prefixes` girdisi atılmış yolla da eşleşir
  (varsayılan `["/index.php"]`; `[]` bunu kapatır); yani `/index.php/api/x` de
  `/api/` rotasına düşer. Bu rotaların öneklerini o girdi olmadan yazın:
  `/index.php/admin/` değil `/admin/`; ilki reddedilir. `pass` rotaları hiçbir şeyi
  atmaz.
- `pass` rotaları **ham** yolla eşleşir: bütün segmentler halinde, bayt bayt ve
  büyük/küçük harf duyarlı olarak. Şüpheli bir yolla, yani nokta segmentleri,
  kodlanmış eğik çizgi ya da ters eğik çizgi, çift ya da alışılmadık kodlamalar
  içeren bir yolla (`/webhooks/../admin`, `/webhooks/%2e%2e/admin`,
  `/webhooks/%252e%252e/admin`) hiçbir zaman eşleşmezler; böylece bir `pass` öneki
  başka yollara ulaşmak için kullanılamaz. Böyle bir istek diğer rotalarla
  karşılaştırılır ya da `challenge` eylemini alır. ASCII dışı karakter içeren yollar
  (`/webhooks/caf%C3%A9`) da şüpheli sayılır ve hiçbir `pass` rotasıyla eşleşmez.
- Her iki durumda da uygulama, istek hedefini istemcinin gönderdiği haliyle alır.

**Sıra.** Rotalar sırayla denenir ve ilk eşleşen kazanır; bu yüzden özel rotaları
genel olanlardan önce yazın. `--check-config`, bir rotanın kendinden sonraki bir
rotayı gizlediği ya da bir `pass` rotasının sonraki bir rotanın yollarının başka bir
yazımını kontrolsüz ileteceği bir tabloyu reddeder
([kesin kurallar](docs/CONFIG.md#cross-key-rules)):

```yaml
routes:   # reddedilir: önce /api/ denenir ve /api/hooks/x yolunu alır
  - { prefix: "/api/", action: ratelimit, per_ip_rps: 20 }
  - { prefix: "/api/hooks/", action: pass }
```

`/api/hooks/` önce yazıldığında tablo geçerlidir. Kuralların tamamı
[docs/CONFIG.md](docs/CONFIG.md#cross-key-rules) içinde (İngilizce).

### Zorluk seçimi

`bits` zorluğundaki bir challenge ortalamada `2^bits` SHA-256 hash'i gerektirir;
sayfa bunu, en fazla 4 Web Worker'da paralel çözülen 4 bulmaca olarak çözer. 4 Worker
ile beklenen süre yaklaşık `2.08 × 2^(bits−2)` bölü tek bir Worker'ın hash hızıdır:
bir bulmaca ortalamada `2^(bits−2)` hash ister, 4 bulmacanın en yavaşı ise bunun
2,08 katı sürer.

- **Hash hızları.** Bir masaüstü bilgisayar Worker başına saniyede yaklaşık 5 milyon
  hash hesaplar; düşük segment telefonlar yaklaşık 10 kat yavaştır. Böyle bir
  telefonda 20 bit yaklaşık 1 saniye, 22 bit yaklaşık 4–5 saniye sürer.
- **Ölçümler:** 4 Worker'lı bir Apple M serisi dizüstü bilgisayarda, çok dalgalanan
  tekil örneklerle: 16 bit yaklaşık 30 ms, 20 bit yaklaşık 0,5 s, 22 bit yaklaşık
  0,6 s.
- **Varsayılanlar** (16 ve 20 bit, `max_bits: 22`) telefonların rahatça
  kullanılabilmesini sağlar. Hash maliyetine güvenmeyin: native ya da GPU tabanlı bir
  çözücü her tarayıcıdan çok daha hızlıdır. Asıl koruma, istemcinin JavaScript
  çalıştırmak zorunda olması ve token ile IP bloğu başına konan sınırlardır. Daha
  yüksek bir zorluk çoğunlukla eski telefonlardaki ziyaretçilerinizi yavaşlatır.

## Yönetim ve loglar

### Yönetim API'si

Yönetim API'si `admin_listen` ayarlanmadıkça kapalıdır; bu adres de bir loopback
adresi olmak zorundadır. Kimlik doğrulaması yoktur: makinedeki her süreç API'yi
kullanabilir; aynı makinede çalışan başka bir servisteki bir sunucu taraflı istek
sahteciliği (SSRF) açığı da ona ulaşabilir. API'yi yalnızca bunun kabul edilebilir
olduğu yerde açın; bir yönetim tokenı ya da Unix soketi yol haritasında. `Host`
başlığı bir loopback adı (`localhost`, `127.0.0.1` ya da `[::1]`, isteğe bağlı bir
portla) olmayan istekler `403` alır; bu da web sayfalarından gelebilecek DNS
rebinding saldırılarını önler.

```sh
curl http://127.0.0.1:9090/healthz                     # "ok"
curl http://127.0.0.1:9090/status                      # mod, seviyeler, hızlar, limiter ve bağlantı istatistikleri (JSON)
curl http://127.0.0.1:9090/metrics                     # bunlar ve fazlası, Prometheus için
curl -X PUT --data always  http://127.0.0.1:9090/mode  # hemen challenge göster, örneğin bir olay sırasında
curl -X PUT --data auto    http://127.0.0.1:9090/mode  # otomatiğe dön
curl -X PUT --data observe http://127.0.0.1:9090/mode  # kimseye challenge gösterme, ama auto kime gösterirdi, say
curl -X PUT --data off     http://127.0.0.1:9090/mode  # hiç challenge gösterme
```

`/healthz`, `/status` ve `/metrics`, `GET` ve `HEAD` isteklerine yanıt verir. `PUT /mode`
en fazla 64 baytlık bir gövde alır: `off`, `observe`, `auto` ya da `always`; baştaki ve
sondaki boşluklar yok sayılır, `Content-Type` ne olursa olsun kabul edilir (`curl --data`
bu yüzden çalışır). `204` döner ve hemen etkili olur, ama kaydedilmez: yeniden
başlatıldığında powgate yapılandırma dosyasındaki `mode` ile açılır. `/status`
insanların okuması içindir ve 1.0'dan önce değişebilir; içindeki hızlar son
saniyelik adımın (tick) değerleridir. Sitenin tamamı ve kendi seviyeleri olan her rota
için toplam hızları, bunların herkesin seviyesine sayılan kısmını (`counted`) ve kaç
istemci grubunun ayrı ölçüldüğünü, kaçının kendine ait bir seviyesi olduğunu
(`sources`) gösterir. `connections` nesnesi açık bağlantıları ve tünelleri üst
sınırlarıyla birlikte, işlenmekte olan istekleri de geldikleri IP bloklarının
sayısıyla birlikte gösterir. `would_refuse`, mod `observe` iken gelen ve `auto` modunun
geri çevireceği istekleri sayar. [Bilinen bot listeleriniz](#bilinen-botlara-her-zaman-challenge-gösterin)
varsa `suspects`, her listede kaç ağ olduğunu, listenin ne kadar eski olduğunu ve
listedeki istemcilerden kaç istek geldiğini gösterir.

### Metrikler

`/metrics`, powgate'in saydıklarını Prometheus metin biçiminde sunar: istekleri
sonuçlarına göre, çözüm gönderimlerini, uygulamanızın yanıtlarını ve hatalarını, koruma
seviyelerini ve istek hızlarını, bağlantıları, tünelleri ve işlenmekte olan istekleri üst
sınırlarıyla birlikte, ayrıca bilinen bot listelerinizi. Her metrik
[docs/PROTOCOL.md](docs/PROTOCOL.md#79-admin-api-and-metrics) içinde açıklanır
(İngilizce). Aralarında istemci adresi ya da ağı yoktur.

Aynı makinede çalışan bir Prometheus bunları yönetim API'sinden okuyabilir. Başka bir
konteynerde ya da makinede çalışan bir Prometheus ve konteyner platformlarının sağlık
kontrolleri (probe) için yalnızca `/metrics` ve `/healthz` sunan ayrı bir dinleme adresi
vardır:

```yaml
metrics_listen: "0.0.0.0:9091"   # herhangi bir adres; ayarlanmazsa kapalı
```

Burada kimlik doğrulaması yoktur: bağlanabilen herkes istek hızlarınızı, rota öneklerinizi,
bilinen bot listelerinizin adlarını ve modu görür. Bu adresi özel bir ağda tutun ve
**asla internete açmayın**.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: powgate
    static_configs:
      - targets: ["powgate:9091"]      # başka bir konteyner: metrics_listen
      # - targets: ["127.0.0.1:9090"]  # aynı makine: admin_listen
```

(9090, Prometheus'un kendi varsayılan portudur. İkisi aynı makinede çalışıyorsa birine
başka bir port verin.)

Başlangıç için üç alarm [`examples/compose/alerts.yml`](examples/compose/alerts.yml)
dosyasında hazır: koruma herkes için devrede, uygulama yanıt vermiyor, bağlantı sınırına
yaklaşılıyor. [Demoda](examples/compose/README.md#watch-it-in-prometheus) (İngilizce) bu
dosyayı kullanan bir Prometheus da vardır; böylece alarmları kendi bilgisayarınızda bir
saldırı sırasında izleyebilirsiniz.

`/healthz`, powgate'in kendisi çalıştığı sürece yanıt verir; uygulamanız hakkında bir şey
söylemez.

### Loglar

powgate varsayılan olarak `info` seviyesinde stderr'e log yazar. Değiştirmek için
`RUST_LOG` kullanın; örneğin `RUST_LOG=powgate=debug` ya da `RUST_LOG=warn`. Açılışta
tek bir istemci grubunun hangi hızlardan itibaren yalnız kendisinin challenge göreceğini
yazar; bunun için tek bir sayfa görüntülemesi yetiyorsa ya da mod, kimseye challenge
göstermeyen `observe` ise uyarır. Koruma seviyesindeki değişiklikler ve yönetim API'siyle
yapılan mod değişiklikleri uyarı (warn) olarak loglanır; üretilmiş bir anahtar, dolan
bağlantı sınırı (`limits.max_connections`), örneğin dosya tanımlayıcısı kalmadığı için
kabul edilemeyen bağlantılar, `limits.max_keys` sınırına ulaşan hız sınırlayıcıları (her
biri dakikada en fazla bir kez) ve ön proxy'nize benzeyen ama `trusted_proxies` listesinde
olmayan bir bağlantı da (en fazla 10 dakikada bir) uyarı üretir. Kendine ait bir koruma
seviyesi alan istemci grupları da uyarı olarak loglanır; sitenin tamamı için ve kendi
seviyeleri olan her rota için saniyede en fazla bir satır yazılır. Satırda kaç grup olduğu
ve en fazla üçünün ağı ile hızları bulunur:

```text
global: 1 client group got a protection level of its own: 203.0.113.0/24 (level 2, 812.3 requests/s, 0.0 upstream 404s/s)
```

`observe` ve `off` modları kimseye challenge göstermez. Bu modlarda seviyelerle ilgili
satırlar `mode observe, nothing is challenged:` ya da `mode off, nothing is challenged:`
ile başlar ve ne olacağını (would) söyler, ne olduğunu değil.

powgate logunu hiçbir zaman beklemez. Okuyan taraf yetişemediği için stderr tıkanırsa en
fazla 1 MB'lık satır bellekte bekler. Bundan fazlası atılır; hiç yazılamayan satırlar da
kaybolur. Log yeniden yazılabildiğinde kaç satırın eksik olduğunu, eksik oldukları yerde
bildirir:

```text
WARN powgate::log: lines of the log missing here: 37 (stderr was blocked, or writing to it failed)
```

### Kaynak sınırları

Bu ayarlar powgate'in açık tuttuğu kaynaklara üst sınır koyar ve tüm trafiğe
uygulanır: izin listesindeki istemciler ve `pass` rotaları da muaf değildir.

| Anahtar                      | Varsayılan | Neyi sınırlar                                  | Sınıra ulaşınca |
|------------------------------|------------|------------------------------------------------|-----------------|
| `limits.max_connections`     | 4096       | açık istemci bağlantıları (`admin_listen` ve `metrics_listen` bağlantıları sayılmaz; `forward_auth.listen` için ayrıca aynı sayıda yer vardır) | powgate yeni bağlantı kabul etmeyi bırakır; yeni bağlantılar biri kapanana kadar çekirdeğin kuyruğunda bekler |
| `limits.per_block_in_flight` | 256        | bir istemci grubunun aynı anda iletilmekte olan istekleri ve çözüm gönderimleri | `Retry-After: 1` ile `429 rate_limited` |
| `limits.max_tunnels`         | 1024       | aynı anda açık WebSocket (upgrade edilmiş) bağlantıları | `Retry-After: 30` ile `503 {"error":"too_many_tunnels"}` |
| `limits.per_block_tunnels`   | 256        | bir istemci grubunun aynı anda açık WebSocket bağlantıları | aynı `503` |
| `timeouts.write_stall`       | 30s        | istemciye yazmanın en fazla ne kadar tıkalı kalabileceği | bağlantı kapatılır; server-sent events gibi sessiz akışlar etkilenmez |
| `timeouts.tunnel_idle`       | 10m        | bir tünelin iki yönde de hiç bayt taşımadan ne kadar kalabileceği | tünel kapatılır |
| `timeouts.upload_min_rate`   | 1024       | 10 saniyelik bir ek sürenin ardından bir istek gövdesinin bayt/saniye cinsinden en düşük ortalama hızı | `408 {"error":"request_timeout"}`; bağlantı kapatılır |
| `timeouts.upload`            | kapalı     | bir istek gövdesinin toplamda en fazla ne kadar sürebileceği | `408`, ya da gövdeyi uygulama okumuyorsa `504` |

- **Bellek:** En kötü durumda açık tutulan bir bağlantı yaklaşık 0,2 MB yer kaplar;
  4096 bağlantı yaklaşık 0,8 GB eder. Küçük bir sunucuda `limits.max_connections`
  değerini düşürün.
- **Dosya tanımlayıcıları:** powgate bağlantı başına yaklaşık iki tane kullanır
  (istemci ve upstream); bu yüzden yaklaşık 2 × `limits.max_connections` açık
  dosyaya izin verin (`ulimit -n` ya da bir systemd biriminde `LimitNOFILE=`).
- **İstemci grupları:** Blok başına sınırlar, IPv4 istemcilerde IP bloğunu (`/24`),
  IPv6 istemcilerde `/64`'ü değil `/48`'i (`limits.ipv6_concurrency_prefix`) bir
  grup sayar; çünkü tek bir IPv6 tahsisi binlerce `/64` içerir. Bir operatör
  kullanıcılarınızın çoğuna aynı `/48`'den `/64`'ler veriyorsa bu kullanıcılar o
  grubun yerlerini paylaşır: sınırları yükseltin ya da öneki 56 veya 64 yapın. Koruma
  seviyeleri de aynı grupları birbirinden ayırır.
- **Herkes tek bir grupta:** `trusted_proxies` ön proxy'nizle eşleşmiyorsa bütün
  ziyaretçiler tek bir istemci grubu sayılır. Blok başına sınırları paylaşırlar ve
  eşiklerin dörtte birinde, varsayılanlarla sitenin tamamı saniyede 50 isteğe
  ulaşınca, hepsi birden challenge görür. Proxy özel ya da loopback bir adresten
  bağlanıyorsa log bu konuda uyarır. `trusted_proxies` listesini düzeltin; geçici
  çözüm olarak `adaptive.source_share: null` eşikleri eski değerlerine döndürür.
- **Yavaş yüklemeler:** `timeouts.upstream` (60 saniye) bir ilerleme zaman aşımıdır:
  istek gövdesi en fazla bu kadar duraklayabilir (daha uzun bir duraklama
  `408 {"error":"request_timeout"}` alır); uygulama bu süre içinde yanıt vermezse
  powgate `504 {"error":"gateway_timeout"}` döner. Ayrıca
  `timeouts.upload_min_rate`, istemci powgate'i toplam 10 saniye beklettikten sonra
  gövdenin ortalama en az 1 KiB/s hızla gelmesini şart koşar; yalnızca istemciyi
  bekleyerek geçen süre sayılır. `null` bu kontrolü kapatır.

### Kapatma

powgate SIGTERM ya da SIGINT alınca dinlediği portları kapatır, boştaki bağlantıları
ve WebSocket tünellerini hemen kapatır ve işlenmekte olan isteklere bitmeleri için en
fazla 10 saniye tanır; ardından hâlâ açık olanları, örneğin server-sent events
akışlarını kapatır. İkinci bir sinyal alırsa hemen çıkar.

## Performans

powgate'in maliyeti ve tepki hızı; varsayılan seviyelerle bir Apple M5 üzerinde ölçüldü. Yük
üreteci, powgate ve uygulama aynı makinede çalıştığı için bu sayılarda ağ gecikmesi yoktur.

| Soru | Yanıt |
|------|-------|
| Kimse challenge görmezken bir istek ne kadar uzun sürer? | medyanda yaklaşık 28 µs, 99. yüzdelikte 35 µs daha uzun |
| Saniyede kaç istek geçer? | 32 bağlantıyla 93.000, powgate olmadan 187.000. Üç program da aynı on çekirdeği paylaştığı için bu bir alt sınırdır |
| Tek bir istemci ağı 12 saniye boyunca saniyede 1.000 istek gönderiyor. Kaçı uygulamaya ulaşır? | 12.000 istekten yaklaşık 500'ü, hepsi ilk yarım saniyede |
| Bu sırada her saniye bir sayfa açan 20 ziyaretçi ne fark eder? | hiçbir şey: 240 sayfanın hepsi challenge olmadan hemen gelir |
| Her biri saniyede yalnızca 5 istek gönderen ağlara karşı koruma ne zaman devreye girer? | 80 ağla 5,6, 160 ağla 2,9, 320 ağla 1,9 saniye sonra. Ondan sonra hiçbir istekleri uygulamaya ulaşmaz |

`cargo run --release --example loadgen -- all` bunları kendi makinenizde yaklaşık iki
dakikada ölçer. Çıktının tamamı [docs/BENCHMARKS.md](docs/BENCHMARKS.md) içindedir
(İngilizce).

## Tehdit modeli ve sınırlar

powgate, HTTP isteği selini gönderen taraf için pahalı hale getirir ve onu
uygulamanızdan uzak tutar. Neyi yapmadığını da açıkça söylemek gerekir:

- **Yalnızca 7. katman.** powgate HTTP isteklerini görür. Ağ ya da taşıma
  katmanındaki saldırılar (örneğin UDP amplification ya da SYN flood), powgate daha
  hiçbir şey görmeden hattınızı doldurur ya da çekirdeği tüketir; bunlar için
  barındırma sağlayıcınızın ya da bir trafik temizleme (scrubbing) hizmetinin
  korumasına ihtiyacınız var. powgate'in kendisi de `limits.max_connections`
  sınırına kadar bağlantı kabul eder ve bu bağlantılardaki her isteğin başlığını
  okur: koruma istek başına ucuzdur, ama bedava değildir.
- **Proof-of-work bir duvar değil, bir maliyettir.** Native kod SHA-256
  bulmacalarını tarayıcıdan yaklaşık 100 kat hızlı çözer, GPU'lar ise çok daha
  hızlı. Kararlı bir saldırgan challenge'ları çözebilir. powgate'in sağladığı şudur:
  her IP bloğu kendi tokenlarının bedelini öder, her tokenın süresi dolar (varsayılan
  30 dakika) ve her token hız sınırına tabidir (saniyede 50 istek, 200'lük burst).
  Hızlı bir çözücü tek bir IP bloğunda çok sayıda token üretebileceği için
  doğrulanmış trafiğe IP bloğu başına bir üst sınır da konur (saniyede 300 istek,
  600'lük burst); çözüm gönderimleri de sınırlıdır (IP bloğu başına dakikada 300).
  İsteyebileceğiniz zorluğu, hizmet vermek istediğiniz en yavaş cihazlar belirler:
  eski bir telefon, bir masaüstü bilgisayardan kat kat yavaştır (bkz.
  [Zorluk seçimi](#zorluk-seçimi)).
- **Birkaç ağ birlikte korumayı yine de herkesin önüne getirebilir.** Tek bir istemci
  grubu bunu yapamaz: önce kendine ait bir seviye alır ve o ana kadar bir eşiğin
  yarısından azını doldurur. Ama her biri kendi eşiğinin hemen altında kalan birkaç
  grup, çok sayıda sıradan ziyaretçi gibi görünür: varsayılanlarla herkesin seviyesini
  yükseltmek için üç ila beş, yüksek tutmak için iki ya da üç grup yeter. Olağan
  trafiğiniz zaten bir eşiğin yarısına ulaşıyorsa tek bir grup dengeyi bozabilir; bu
  yüzden eşikleri olağan en yoğun trafiğinizin en az iki katına ayarlayın.
  `limits.max_keys` (100 000) sayısından daha çok grupta adresi olan bir saldırgan da
  grupları ayıran tabloyu doldurur; sonraki gruplar v0.1'deki gibi yalnızca birlikte
  sayılır.
- **Challenge'ları çözen ağlar, sayıları ne olursa olsun geçer.** Kendi eşiğini aşan bir ağ
  tek başına challenge görür. İstemcileri challenge'ları çözerse doğrulanmış trafiğin
  sınırlarına kadar geçer: token başına saniyede 50, IP bloğu başına 300 istek. İster tek
  bir ağ olsun ister yüz tane, ne herkesin seviyesi ne de bu seviyenin zorluğu buna tepki
  verir. Böyle ağların sayısını `/metrics` içinde `powgate_sources_gated` verir; ayrıca
  `powgate_engine_rate`, `scope="total"` için `scope="counted"` için olduğundan çok daha
  yüksektir. `/status` içinde `sources` nesnesine ve `counted` yanındaki `rps` değerine
  bakın. Bu kadarı uygulamanız için fazlaysa `limits.per_block_rps` değerini düşürün.
  `adaptive.source_share: null` ile bu trafik v0.1'deki gibi herkesin seviyesini yükseltir.
- **Düşük eşikler sıradan ziyaretçilere challenge gösterir.** Siteniz ne kadar küçük
  olursa olsun bir eşik, tek bir tarayıcının bir sayfa için gönderdiği isteklere de yer
  bırakmalıdır; bu 100 dosyayı bulabilir, hatta aşabilir. Varsayılan `source_share` ve
  `window` ile sitenin tamamı için pratik kural: `rps` değerini 40'ın altına indirmeyin.
  `rps: 20` ile 80 dosyalı tek bir sayfayı açan bir ziyaretçinin bu isteklerinden 32'si
  geri çevrilir. Aynısı `/` önekli bir rotanın seviyeleri için de geçerlidir. powgate böyle
  seviyeler için açılışta ve `--check-config` ile uyarır.
- **Sel gönderenin komşuları da onunla birlikte challenge görür.** Grup bir kişi değil,
  bir ağdır: aynı `/24` ya da IPv6 `/48` içindeki herkes onun seviyesini paylaşır.
- **Herkesin seviyesinin yükselmesi bir tick bekler.** Bu seviye saniyelik adımlarla
  (tick) değişir. Çok sayıda gruptan bir sonraki adımdan önce gelen kısa bir ani yük
  uygulamaya ulaşır; dalgalar halinde gelen (pulsing) bir saldırı da seviye düştükten
  sonraki her dalganın başında kısa bir süre geçer. Tek bir grubun ani yükü ise daha
  sürerken kesilir: varsayılanlarla yaklaşık 500 istekten ya da 75 upstream `404`
  yanıtından sonra.
- **Açık tüneller açık kalır.** Seviye yükselmeden önce açılmış WebSocket
  bağlantıları, trafik taşıdıkları sürece açık kalır.
- **Alışılmadık yol yazımları.** Yol normalleştirme ASCII ve yüzde kodlaması
  (percent-encoding) üzerinde çalışır. Büyük/küçük harf dönüşümleri (bazı
  framework'lerin `i` saydığı noktasız `ı` gibi) ya da NFKC normalleştirmesi gibi
  Unicode hileleri kapsam dışıdır; aynı anda iki normalleştirme gerektiren yazımlar
  (`/api%252e/x`), dörtten fazla katmanlı yüzde kodlaması, Windows 8.3 kısa adları
  (`/administrator/` yerine `/ADMINI~1/`) ve baştaki bir `strip_prefixes` girdisi
  olmayan front controller'lar (`/app/index.php/admin/`) da öyle. Böyle bir yazımı
  çözen bir uygulamanın önünde bir `ratelimit` ya da `challenge` rotası
  atlanabilir; bir `pass` öneki ise yine de başka yollara ulaşmak için
  kullanılamaz. Ayrıntılar
  [docs/PROTOCOL.md](docs/PROTOCOL.md#76-route-matching-and-suspicious-paths)
  içinde (İngilizce).
- **Sorgu dizeleri (query string).** Rotalar yalnızca yola bakar, sorguya hiçbir
  zaman bakmaz. Bir sorgu parametresine göre yönlendiren uygulamalar, örneğin
  WordPress'in REST API'si (`/wp-json/wp/v2/users` için
  `/?rest_route=/wp/v2/users`), bu yüzden yol üzerindeki bir rotanın kapsamına
  girmez: böyle bir istek kendi yolunun eylemini alır, çoğunlukla hiçbir rotayla
  eşleşmez. Bu durumda seviye 0'da bir `ratelimit` rotasının sınırına takılmaz,
  koruma etkinken de her sayfa gibi challenge görür. Bu isteklere daha hassas
  seviyeler uygulamak için `/` önekli ve kendi `adaptive` seviyeleri olan bir
  `challenge` rotasını en son rota olarak ekleyin (önceki hiçbir rotanın eşleşmediği
  her yolu kapsar; `adaptive` olmadan hiçbir şeyi değiştirmezdi) ya da genel
  seviyelere güvenin. Bu rota sayfalarınızı bütün dosyalarıyla birlikte kapsar; bu yüzden
  yukarıda düşük eşikler için verilen pratik kural onun için de geçerlidir. `/` için bir
  `ratelimit` rotası tanımlamayın: eşleşmeyen her yolu korumanın dışına alırdı.
- **IPv6 rotasyonu.** Tokenlar ve sınırlar IP bloklarına bağlıdır: varsayılan olarak
  IPv4 için /24, IPv6 için /64. Büyük IPv6 bloklarına sahip olanlar /64 blokları
  sürekli değiştirebilir (bir /48 içinde 65.536 tane vardır); bu, blok başına her
  bütçeyi katlar ve her bloğu yeni bir bağlam yapar. `cookie.ipv6_prefix: 56` ya da
  `48` ile daha kaba bağlayabilirsiniz; bedeli, daha fazla gerçek kullanıcının aynı
  gruba düşmesidir. Bellek her iki durumda da sınırlı kalır (`limits.max_keys`).
  İşlenmekte olan istek ve tünel sınırları ile koruma seviyeleri IPv6 istemcileri
  zaten `/48` düzeyinde gruplar (bkz. [Kaynak sınırları](#kaynak-sınırları)); `/64`
  değiştirmek bunları katlamaz.
- **Kimliği güvenilen proxy'ler belirler.** powgate `X-Forwarded-*`, istemci IP ve
  benzeri başlıkları uygulamaya yalnızca `trusted_proxies` listesindeki
  bağlantılardan iletir. Uygulamanız kimlik doğrulayan bir proxy'nin
  `X-Forwarded-User` gibi kimlik başlıklarına güveniyorsa bu listeyi o başlıkları
  koyan proxy'lerle sınırlı tutun: güvenilen başka bir bağlantı kendini herhangi bir
  kullanıcı olarak tanıtabilir.
- **CGNAT ve paylaşılan adresler.** Operatörlerin büyük ölçekli NAT'ı (CGNAT)
  arkasındaki kullanıcılar aynı IP bloğunu paylaşır. Tokenları paylaşmazlar (her
  tarayıcı kendi challenge'ını çözer), ama verify sınırını, `ratelimit` rotalarının
  sınırlarını, doğrulanmış trafik için blok başına üst sınırı ve işlenmekte olan
  istekler ile tüneller için blok başına sınırları paylaşırlar. Varsayılanlar bu
  yüzden cömerttir; kullanıcılarınızın önünde büyük NAT'lar varsa
  değerleri yükseltin. Koruma seviyeleri için de tek bir istemci grubudurlar: bir
  eşiğin dörtte birine (varsayılanlarla saniyede 50 istek ya da bir anda 500) ulaşan
  bir operatör NAT'ı, kampüs ya da ofis, içindeki hiç kimse olağan dışı bir şey
  yapmasa da bütün olarak challenge görür. v0.1'de bunun için dört kat trafik
  gerekiyordu. Log böyle bir ağın adını verir: tanıdığınız bir ağsa `allowlist` içine
  ekleyin ya da eşikleri veya `adaptive.source_share` değerini yükseltin (en fazla 0.5;
  `null` bu ayrımı kapatır). Ağ değiştiren kullanıcılar (Wi-Fi'dan mobil veriye) yeni bir
  IP bloğuna düşer ve yeni bir challenge çözer.
- **JavaScript çalıştırmayan istemciler** (curl, birçok RSS okuyucu, metin tabanlı
  tarayıcılar, JavaScript'i kapalı tarayıcılar) yalnızca koruma etkinken engellenir;
  adresleri [bilinen bot listelerinden](#bilinen-botlara-her-zaman-challenge-gösterin) birinde
  değilse seviye 0'da her şey geçer. Bu tür istemciler için `pass` ya da `ratelimit`
  rotaları tanımlayın ya da ağlarını izin listesine ekleyin.
- **Arama motorları.** `auto` modunda arama motoru botları sitenizi saldırı anları
  dışında normal görür; bir bot tek başına bir eşiğin dörtte birine ulaşırsa ya da
  adresi bilinen bot listelerinden birindeyse yalnız kendisi challenge görür. Koruma etkinken
  HTML sayfa istekleri challenge sayfasıyla birlikte `503`, `robots.txt`, görseller ya da
  feed'ler gibi diğer istekler ise genellikle `429 challenge_required` alır; ikisinde de
  `Retry-After` vardır. Arama motorları bunları geçici hata sayar ve daha sonra yeniden
  gelir; ancak günlerce açık kalan bir koruma taramayı azaltabilir. `always` modunda
  botlar sürekli challenge görür: yayımladıkları adres aralıklarını `allowlist` içine
  ekleyin. powgate, herkesin taklit edebileceği User-Agent'a hiçbir zaman güvenmez.
- **Yeniden başlatma ve birden çok instance.** Seviyeler ve hız sınırı sayaçları
  bellekte tutulur ve yeniden başlatmadan sonra sıfırdan başlar; gizli anahtar aynı
  kaldıkça tokenlar geçerli kalır. Bir yük dengeleyicinin arkasındaki instance'lar
  yalnızca kendi trafiklerini ölçer ve sınırlar; aynı anahtara ve senkronize
  saatlere ihtiyaç duyarlar.
- **Anahtarı değiştirmek** tüm tokenları ve açık challenge'ları geçersiz kılar;
  koruma etkinse ziyaretçiler yeni bir challenge çözer. Kademeli anahtar rotasyonu
  yol haritasında.
- **Kapsam.** Instance başına tek upstream, upstream'e düz HTTP/1.1, kendi
  TLS desteği yok ve henüz bağımsız bir güvenlik denetimi yapılmadı.

## Gizlilik

powgate olabildiğince az veri işleyecek şekilde tasarlandı:

- **Tek çerez, yalnızca gerektiğinde.** Token çerezi (varsayılan adı `powgate`)
  yalnızca bir tarayıcı challenge'ı çözdükten sonra konur; bu da yalnızca koruma
  etkinken ya da ziyaretçinin adresi
  [bilinen bot listelerinden](#bilinen-botlara-her-zaman-challenge-gösterin) birindeyse olur. Zorunlu bir
  güvenlik çerezidir: `HttpOnly`, `SameSite=Lax`, yalnızca sizin host'unuz için, HTTPS
  üzerinden `Secure` ve `cookie.ttl` boyunca (varsayılan 30 dakika) geçerli. İçinde bir
  sürüm, bir anahtar kimliği, bir son kullanma zamanı, bir zorluk ve bir MAC bulunur;
  kimlik belirten bir bilgi yoktur: bağlı olduğu IP bloğu ve User-Agent MAC'in
  kapsamındadır, ama ne çerezde ne de sunucuda saklanır. powgate çerezi istekleri
  iletmeden önce kaldırır; uygulamanız onu hiç görmez.
- **Sekmede bir yenileme sayacı.** Challenge sayfası, yenileme döngüsüne girmemek
  için kendi otomatik yenilemelerini `sessionStorage` içinde sayar (sayfa başına bir
  sayı ve bir zaman damgası). Bu değer tarayıcıdan dışarı çıkmaz ve sekme kapanınca
  silinir.
- **Takip yok, üçüncü taraf yok.** Challenge sayfası yalnızca powgate'in
  `/.powgate/` altındaki kendi dosyalarını yükler: CDN yok, web fontu yok, analitik
  yok, harici bir CAPTCHA hizmeti yok. powgate veritabanı tutmaz; token ya da IP
  bloğu başına tutulan hız sınırı sayaçları ve istemci ağı başına tutulan istek hızları
  kısa süre bellekte kalır. Bilinen bot listeleri sunucunuzdaki dosyalardır: powgate
  adresleri bunlarla kendisi karşılaştırır, kimseye sormaz.
- **Logda adres değil, ağ.** Bir istemci ağı, istek seli gönderdiği için ya da büyük ve
  yoğun olduğu için kendine ait bir koruma seviyesi alınca powgate bu ağı (tam adresi
  değil, örneğin `203.0.113.0/24` ya da `2001:db8:1::/48`) hızlarıyla birlikte loglar;
  sitenin tamamı için ve kendi seviyeleri olan her rota için saniyede en fazla üç ağ.
  `cookie.ipv4_prefix` değerini 32 yaparsanız bu "ağ" tek bir adrestir.
- **Tam adres yalnızca tek bir durumda, o da asla genel (public) bir adres değil.**
  `trusted_proxies` listesinde olmayan bir bağlantı loopback, özel ya da link-local bir
  adresten `X-Forwarded-For` gönderirse ya da powgate'e bir isteği
  [sorarsa](docs/FORWARD-AUTH.md) powgate bu adresi loglar (en fazla 10 dakikada bir),
  çünkü bu büyük olasılıkla ön proxy'nizdir. Yerel bir ağda bir kullanıcının cihazı da
  olabilir. Bunun ve yukarıdaki ağların dışında, varsayılan log seviyesinde powgate'in
  logunda istemciye işaret eden bir şey yoktur; `debug` seviyesinde powgate'e bağlanan
  adresler de yazılır, bunlar normalde ön proxy'nizin adresleridir.
- **Metriklerde yalnızca sayılar.** `/metrics` ve `/status` içinde ne adres ne de ağ
  bulunur.

Hukuki tavsiye değil, yalnızca bağlam olarak: takip ve üçüncü taraf isteği içermeyen
tek bir zorunlu güvenlik çerezini KVKK ya da AB'nin GDPR'ı gibi veri koruma
kuralları karşısında açıklamak genellikle kolaydır. Kendi yükümlülüklerinizi kontrol
edin; özellikle ön proxy'nizin ve uygulamanızın IP adresi içeren erişim loglarını ve
powgate'in logunu ne kadar sakladığınızı.

## Anubis ile karşılaştırma

Techaro'nun geliştirdiği [Anubis](https://github.com/TecharoHQ/anubis), en bilinen
açık kaynaklı proof-of-work koruma aracıdır: asıl olarak yapay zekâ botlarını
(scraper) küçük sitelerden uzak tutmak için yapılmış, olgun ve yaygın kullanılan bir
proje. powgate bununla ilişkili ama farklı bir sorunu çözer ve varsayılanları
farklıdır:

|                       | powgate                                                       | Anubis                                                        |
|-----------------------|---------------------------------------------------------------|---------------------------------------------------------------|
| Varsayılan davranış   | şeffaf; yalnızca trafik saldırıya benzerken (`auto`) ya da her zaman (`always`) challenge gösterir | bir bot politikasına göre challenge gösterir; varsayılan politika tarayıcıya benzeyen her istemciye challenge gösterir |
| Neye göre karar verir | yerleşik: proxy'lenen trafiğin istek ve upstream `404` hızları, istemci ağı başına, rota başına ve sitenin tamamı için, seviyeler ve histerezisle; isteğe bağlı olarak dosyalardan okunan ağ listeleri de | User-Agent, yol, başlıklar, adres aralıkları ve ifadeler (expression) üzerine politika kuralları, ağırlıklar ve eşiklerle; ifadeler sistemin yük ortalamasını (load average) da kullanabilir (varsayılan politikada bu kurallar yorum satırı olarak gelir) |
| Challenge             | 4 bulmacaya bölünmüş SHA-256 proof-of-work                    | SHA-256 proof-of-work ve meta-refresh challenge dahil birkaç yöntem |
| Durum                 | HMAC ile imzalı challenge ve tokenlar, bellekte sayaçlar; kurulacak bir şey yok | geçici veriler için bir depolama altyapısı: varsayılan olarak bellek; ya da bbolt, S3 uyumlu depolama veya Valkey |
| Entegrasyon           | reverse proxy; ya da [proxy'nizin yanında](docs/FORWARD-AUTH.md) (Traefik, Caddy, Nginx), ama daha az korumayla: `404` oranına göre seviye, istek ve WebSocket üst sınırı ve yükleme zaman aşımı yok | reverse proxy ya da proxy'nizin yanında subrequest kimlik doğrulaması |
| Dil ve lisans         | Rust, MIT                                                     | Go, MIT                                                       |
| Olgunluk              | v0.4, deneysel                                                | olgun ve yaygın kullanımda                                    |

Zengin bir politika diliyle sürekli açık bir bot filtresi istiyorsanız Anubis daha
kapsamlı ve kendini kanıtlamış bir seçimdir. powgate başka bir dengeyi hedefler:
saldırı başlayana kadar kimsenin korunduğunu fark etmediği, instance'lar arasında
bir anahtardan başka hiçbir şeyin paylaşılmadığı bir site. (Karşılaştırma Aralık
2026 itibarıyladır; güncelliğini yitirmiş ya da haksız bir şey görürseniz lütfen bir
issue açın.)

## Yol haritası

v0.4 sonrası için fikirler; belirli bir sırası yok ve söz değildir:

- WebAssembly çözücü ve seçenek olarak belleği yoğun kullanan bulmacalar (Argon2 ya
  da scrypt)
- upstream gecikmesine ve `5xx` yanıt oranına göre tetikleme
- arama motoru adres listeleri (Google, Bing) ve ters DNS doğrulaması
- rustls ve ACME ile yerleşik TLS
- upstream için eşzamanlılık sınırı (yük atma / load shedding)
- anahtar rotasyonu
- yönetim API'si için bir yönetim tokenı ya da Unix soketi

## Katkı, güvenlik ve lisans

- Katkılarınızı bekliyoruz; [CONTRIBUTING.md](CONTRIBUTING.md) (İngilizce) geliştirme
  ortamını ve CI'ın çalıştırdığı kontrolleri anlatır. Değişiklikler
  [CHANGELOG.md](CHANGELOG.md) dosyasında listelenir.
- Güvenlik açıklarını lütfen herkese açık issue'larda değil, [SECURITY.md](SECURITY.md)
  dosyasında anlatıldığı gibi gizli olarak bildirin.
- powgate [MIT Lisansı](LICENSE) ile lisanslanmıştır.
