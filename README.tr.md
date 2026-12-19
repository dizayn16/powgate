# powgate

[English](README.md) | **Türkçe**

[![CI](https://github.com/dizayn16/powgate/actions/workflows/ci.yml/badge.svg)](https://github.com/dizayn16/powgate/actions/workflows/ci.yml)

powgate, TLS'i sonlandıran ön proxy'niz (Caddy ya da Nginx) ile web uygulamanız
arasında çalışan, kendi sunucunuzda barındırdığınız bir reverse proxy'dir. Normal
trafikte tamamen şeffaftır: istekleri uygulamaya iletir (yalnızca API rotaları için
koyduğunuz hız sınırları geçerlidir), çerez koymaz, JavaScript çalıştırmaz. Trafik saldırıya benzemeye başladığında "saldırı altında" modunu
kendiliğinden açar: tarayıcılar, istekleri uygulamaya ulaşmadan önce kısa bir
SHA-256 proof-of-work (iş kanıtı) bulmacası çözer. Trafik sakinleşince koruma yine
kendiliğinden kapanır.

- **Saldırı olana kadar görünmez.** Koruma seviyesi 0'dayken powgate, `ratelimit`
  rotaları için tanımladığınız hız sınırları dışında sıradan bir proxy'dir.
- **Kendiliğinden devreye girer.** İstek hızı ya da uygulamanın döndürdüğü `404`
  yanıtlarının hızı bir eşiği aşınca koruma seviyesi hemen yükselir, sonra yavaşça
  (histerezisle) iner; kimsenin nöbet tutması gerekmez. İsterseniz korumayı çalışma
  sırasında elle açıp kapatabilirsiniz.
- **Durumsuz.** Challenge'lar ve çerezler HMAC ile imzalanır; veritabanı ya da
  Redis yoktur. Birden çok instance için aynı gizli anahtar (ve senkronize saatler)
  yeterlidir.
- **Sınırlı bellek.** Tüm sayaçlar bellekte, boyutu sınırlı tablolarda tutulur.
- **Küçük ve denetlenebilir.** Kendi kodunda `unsafe` bulunmayan tek bir Rust
  binary'si ve bağımsız bir referans uygulamasından üretilen test vektörleriyle
  yazılı bir [protokol belgesi](docs/PROTOCOL.md).
- **Gizliliğe saygılı.** Tek bir zorunlu güvenlik çerezi; takip yok, üçüncü taraf
  isteği yok.

> **Durum: v0.1, deneysel.** powgate yeni bir proje ve henüz bağımsız bir güvenlik
> denetiminden geçmedi. Yapılandırma, protokol ve `/status` çıktısı 1.0'dan önce
> değişebilir. Önce bir test (staging) sitesinde deneyin.

## İçindekiler

- [Nasıl çalışır](#nasıl-çalışır)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Yapılandırma](#yapılandırma)
- [Yönetim ve loglar](#yönetim-ve-loglar)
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

- **Hızlı yükselir:** Bir eşiğe ulaşılınca seviye, bir sonraki saniyelik adımda
  (tick) doğrudan tetiklenen en yüksek seviyeye çıkar.
- **Yavaş iner:** Seviye, `cooldown` süresi (varsayılan 5 dakika) boyunca kesintisiz
  sakin kalınca bir kademe iner. Sakin olmak şu demek: tüm hızlar mevcut seviyenin
  eşiklerinin %70'inin (`hysteresis`) altında ve korumanın geri çevirdiği isteklerin
  hızı da o seviyenin en büyük eşiğinin %70'inin altında. Böylece koruma bir
  saldırıyı karşılarken seviye düşmez. Bir sonraki kademe için yeniden bir cooldown
  süresi beklenir.
- Çözülmüş challenge'lar sayılmaz; çözümleri tekrar göndermek seviyeyi düşürmez.
  `pass` ve `ratelimit` rotalarındaki trafik hiç sayılmaz; webhook ya da API
  trafiğindeki ani artışlar sayfalarınızın önüne korumayı getirmez.
- Rotaların kendi, daha hassas seviyeleri olabilir; istek o zaman iki zorluktan
  büyük olanını karşılamalıdır.
- `off` modu hiç challenge göstermez, `auto` (varsayılan) seviyelere uyar, `always`
  her yerde en az seviye 1'i uygular. Mod çalışma sırasında değiştirilebilir.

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

POWGATE_SECRET="$(cat powgate.secret)" powgate --config config.yaml
```

Ortam değişkeni yerine yapılandırmadaki `secret_file` anahtarıyla bu dosyayı
gösterebilirsiniz; systemd gibi bir servis yöneticisiyle bu daha kullanışlıdır
(dosyayı yalnızca powgate'i çalıştıran kullanıcı okuyabilsin). İkisi de yoksa
powgate açılışta rastgele bir anahtar üretir ve bir uyarı loglar; tokenlar o zaman
her yeniden başlatmada geçersiz olur.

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
  adresi listede yoksa her ziyaretçi proxy'nin kendisi gibi görünür; hepsi tek bir
  IP bloğunu, onun sınırlarını ve token bağını paylaşır. Liste gereğinden genişse
  istemciler adreslerini taklit edebilir.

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

### Docker

Henüz yayımlanmış bir imaj yok; [Dockerfile](Dockerfile) ile kendiniz derleyin:

```sh
docker build -t powgate .
```

İmajda distroless bir tabanın üzerinde yalnızca statik binary vardır (shell yok).
İmaj root olmayan 65532 kullanıcısıyla çalışır, 8080 portunu açar ve yapılandırmayı
`/etc/powgate/config.yaml` dosyasından okur. Konteyner için yapılandırma
yukarıdakinden farklıdır:

```yaml
listen: "0.0.0.0:8080"              # konteynerde zorunlu
upstream: "http://app:3000"         # uygulama konteyneri; 127.0.0.1 değil
admin_listen: "127.0.0.1:9090"      # konteynerin kendi loopback adresi
trusted_proxies: ["172.18.0.0/16"]  # örnek; kendi değerinizi aşağıdaki gibi bulun
```

```sh
docker network create mynet   # bir kez; uygulama konteyneri de bu ağda çalışsın
(umask 077 && printf 'POWGATE_SECRET=%s\n' "$(openssl rand -base64 48)" > powgate.env)

docker run -d --name powgate --restart unless-stopped \
  --network mynet \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/config.yaml:/etc/powgate/config.yaml:ro" \
  --env-file powgate.env \
  powgate
```

- **`listen` değeri `0.0.0.0:8080` olmalı.** Varsayılan `127.0.0.1:8080` yalnızca
  konteynerin içinden gelen bağlantıları kabul eder.
- **`upstream`**, uygulamayı konteynerin içinden görüldüğü haliyle göstermeli;
  örneğin ortak ağdaki (yukarıda `mynet`) konteyner adıyla. `127.0.0.1`, powgate
  konteynerinin kendisidir.
- **`trusted_proxies`:** Konteynerin içinden bakıldığında ön proxy `127.0.0.1`
  adresinden bağlanmaz. Host üzerindeki bir proxy genellikle Docker ağının gateway
  adresinden, bir proxy konteyneri ise ortak ağdaki kendi adresinden gelir.
  `docker network inspect mynet` alt ağı (subnet) ve gateway'i gösterir; bundan
  fazlasına güvenmeyin. Sonucu kontrol etmek için uygulamanıza gelen `X-Real-IP`
  başlığına bakın: Bir Docker adresi değil, ziyaretçinin adresi olmalı.
- **Yönetim API'si:** `admin_listen` bir loopback adresi olmak zorunda olduğundan
  API'ye yalnızca konteynerin ağ ad alanının (network namespace) içinden ulaşılır;
  imajda da shell ya da `curl` yoktur. Aynı ağ ad alanını paylaşan yardımcı bir
  konteyner kullanın, örneğin
  `docker run --rm --network container:powgate curlimages/curl -s http://127.0.0.1:9090/status`.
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
| `trusted_proxies`                    | `X-Forwarded-*` başlıklarına kimden gelirse inanılacağını      |
| `secret_file`                        | HMAC anahtarını (`POWGATE_SECRET` önceliklidir)                |
| `mode`                               | `off`, `auto` ya da `always`                                   |
| `adaptive`                           | pencere, cooldown, histerezis, seviyeler (zorluk, eşikler)     |
| `routes`                             | hangi yollarda ne yapılacağını                                 |
| `limits`                             | token başına, IP bloğu başına ve doğrulama için hız sınırlarını |
| `cookie`, `challenge`                | token ömrünü, IP bloğu boyutlarını, challenge ömrünü           |
| `allowlist`                          | hiç challenge görmeyecek istemci ağlarını                      |
| `timeouts`                           | istek başlığı, upstream yanıtı ve boşta bekleme zaman aşımlarını |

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
  trafiği ne hız sınırına tabidir ne de sayılır.
- **API'ler için `ratelimit` kullanın** (uygulamaların, betiklerin ve
  entegrasyonların çağırdığı uç noktalar). Bu istekler IP bloğu başına bir sınıra
  (`per_ip_rps`, `burst`) tabidir ve sınır aşılınca `429` alır, ama hiçbir zaman
  challenge görmez; koruma seviyesini de etkilemez.
- Nokta segmentleri, kodlanmış eğik çizgi ya da ters eğik çizgi içeren yollar
  (`/webhooks/../admin`) hiçbir rotayla eşleşmez ve her zaman `challenge` sayılır;
  böylece bir `pass` öneki başka yollara ulaşmak için kullanılamaz.
- `allowlist`, hiç challenge görmeyecek istemci ağlarını alır; örneğin izleme
  sisteminiz ya da bir arama motorunun yayımladığı adres aralıkları. `ratelimit`
  rotaları bunlara da uygulanır.

## Yönetim ve loglar

### Yönetim API'si

Yönetim API'si `admin_listen` üzerinde dinler; bu bir loopback adresi olmak
zorundadır. Kimlik doğrulaması yoktur. `Host` başlığı bir loopback adı olmayan
istekler reddedilir; bu da web sayfalarından gelebilecek DNS rebinding saldırılarını
önler.

```sh
curl http://127.0.0.1:9090/healthz                    # "ok"
curl http://127.0.0.1:9090/status                     # mod, seviyeler, hızlar, limiter istatistikleri (JSON)
curl -X PUT --data always http://127.0.0.1:9090/mode  # hemen challenge göster, örneğin bir olay sırasında
curl -X PUT --data auto   http://127.0.0.1:9090/mode  # otomatiğe dön
curl -X PUT --data off    http://127.0.0.1:9090/mode  # hiç challenge gösterme
```

`PUT /mode` `204` döner ve hemen etkili olur, ama kaydedilmez: yeniden
başlatıldığında powgate yapılandırma dosyasındaki `mode` ile açılır. `/status`
insanların okuması içindir ve 1.0'dan önce değişebilir; içindeki hızlar son
saniyelik adımın (tick) değerleridir.

### Loglar

powgate varsayılan olarak `info` seviyesinde stderr'e log yazar. Değiştirmek için
`RUST_LOG` kullanın; örneğin `RUST_LOG=powgate=debug` ya da `RUST_LOG=warn`. Koruma
seviyesindeki değişiklikler uyarı (warn) olarak loglanır; üretilmiş bir anahtar ve
`limits.max_keys` sınırına ulaşan hız sınırlayıcıları da uyarı üretir.

## Tehdit modeli ve sınırlar

powgate, HTTP isteği selini gönderen taraf için pahalı hale getirir ve onu
uygulamanızdan uzak tutar. Neyi yapmadığını da açıkça söylemek gerekir:

- **Yalnızca 7. katman.** powgate HTTP isteklerini görür. Ağ ya da taşıma
  katmanındaki saldırılar (örneğin UDP amplification ya da SYN flood), powgate daha
  hiçbir şey görmeden hattınızı doldurur ya da çekirdeği tüketir; bunlar için
  barındırma sağlayıcınızın ya da bir trafik temizleme (scrubbing) hizmetinin
  korumasına ihtiyacınız var. powgate'in kendisi de her bağlantıyı kabul eder ve her
  isteğin başlığını okur: koruma istek başına ucuzdur, ama bedava değildir.
- **Proof-of-work bir duvar değil, bir maliyettir.** Native kod SHA-256
  bulmacalarını tarayıcıdan yaklaşık 100 kat hızlı çözer, GPU'lar ise çok daha
  hızlı. Kararlı bir saldırgan challenge'ları çözebilir. powgate'in sağladığı şudur:
  her IP bloğu kendi tokenlarının bedelini öder, her tokenın süresi dolar (varsayılan
  30 dakika) ve her token hız sınırına tabidir (saniyede 50 istek, 200'lük burst).
  Hızlı bir çözücü tek bir IP bloğunda çok sayıda token üretebileceği için
  doğrulanmış trafiğe IP bloğu başına bir üst sınır da konur (saniyede 300 istek,
  600'lük burst); çözüm gönderimleri de sınırlıdır (IP bloğu başına dakikada 300).
  İsteyebileceğiniz zorluğu, hizmet vermek istediğiniz en yavaş cihazlar belirler:
  eski bir telefon, bir masaüstü bilgisayardan kat kat yavaştır.
- **IPv6 rotasyonu.** Tokenlar ve sınırlar IP bloklarına bağlıdır: varsayılan olarak
  IPv4 için /24, IPv6 için /64. Büyük IPv6 bloklarına sahip olanlar /64 blokları
  sürekli değiştirebilir (bir /48 içinde 65.536 tane vardır); bu, blok başına her
  bütçeyi katlar ve her bloğu yeni bir bağlam yapar. `cookie.ipv6_prefix: 56` ya da
  `48` ile daha kaba bağlayabilirsiniz; bedeli, daha fazla gerçek kullanıcının aynı
  gruba düşmesidir. Bellek her iki durumda da sınırlı kalır (`limits.max_keys`).
- **CGNAT ve paylaşılan adresler.** Operatörlerin büyük ölçekli NAT'ı (CGNAT)
  arkasındaki kullanıcılar aynı IP bloğunu paylaşır. Tokenları paylaşmazlar (her
  tarayıcı kendi challenge'ını çözer), ama verify sınırını, `ratelimit` rotalarının
  sınırlarını ve doğrulanmış trafik için blok başına üst sınırı paylaşırlar.
  Varsayılanlar bu yüzden cömerttir; kullanıcılarınızın önünde büyük NAT'lar varsa
  değerleri yükseltin. Ağ değiştiren kullanıcılar (Wi-Fi'dan mobil veriye) yeni bir
  IP bloğuna düşer ve yeni bir challenge çözer.
- **JavaScript çalıştırmayan istemciler** (curl, birçok RSS okuyucu, metin tabanlı
  tarayıcılar, JavaScript'i kapalı tarayıcılar) yalnızca koruma etkinken engellenir;
  seviye 0'da her şey geçer. Bu tür istemciler için `pass` ya da `ratelimit`
  rotaları tanımlayın ya da ağlarını izin listesine ekleyin.
- **Arama motorları.** `auto` modunda arama motoru botları sitenizi saldırı anları
  dışında normal görür. Koruma etkinken HTML sayfa istekleri challenge sayfasıyla
  birlikte `503`, `robots.txt`, görseller ya da feed'ler gibi diğer istekler ise
  genellikle `429 challenge_required` alır; ikisinde de `Retry-After` vardır. Arama
  motorları bunları geçici hata sayar ve daha sonra yeniden gelir; ancak günlerce
  açık kalan bir koruma taramayı azaltabilir. `always` modunda botlar sürekli
  challenge görür: yayımladıkları adres aralıklarını `allowlist` içine ekleyin.
  powgate, herkesin taklit edebileceği User-Agent'a hiçbir zaman güvenmez.
- **Yeniden başlatma ve birden çok instance.** Seviyeler ve hız sınırı sayaçları
  bellekte tutulur ve yeniden başlatmadan sonra sıfırdan başlar; gizli anahtar aynı
  kaldıkça tokenlar geçerli kalır. Bir yük dengeleyicinin arkasındaki instance'lar
  yalnızca kendi trafiklerini ölçer ve sınırlar; aynı anahtara ve senkronize
  saatlere ihtiyaç duyarlar.
- **Anahtarı değiştirmek** tüm tokenları ve açık challenge'ları geçersiz kılar;
  koruma etkinse ziyaretçiler yeni bir challenge çözer. Kademeli anahtar rotasyonu
  yol haritasında.
- **v0.1'in kapsamı.** Instance başına tek upstream, upstream'e düz HTTP/1.1, kendi
  TLS desteği yok ve henüz bağımsız bir güvenlik denetimi yapılmadı.

## Gizlilik

powgate olabildiğince az veri işleyecek şekilde tasarlandı:

- **Tek çerez, yalnızca gerektiğinde.** Token çerezi (varsayılan adı `powgate`)
  yalnızca bir tarayıcı challenge'ı çözdükten sonra konur; bu da yalnızca koruma
  etkinken olur. Zorunlu bir güvenlik çerezidir: `HttpOnly`, `SameSite=Lax`,
  yalnızca sizin host'unuz için, HTTPS üzerinden `Secure` ve `cookie.ttl` boyunca
  (varsayılan 30 dakika) geçerli. İçinde bir sürüm, bir anahtar kimliği, bir son
  kullanma zamanı, bir zorluk ve bir MAC bulunur; kimlik belirten bir bilgi yoktur:
  bağlı olduğu IP bloğu ve User-Agent MAC'in kapsamındadır, ama ne çerezde ne de
  sunucuda saklanır. powgate çerezi istekleri iletmeden önce kaldırır; uygulamanız
  onu hiç görmez.
- **Sekmede bir yenileme sayacı.** Challenge sayfası, yenileme döngüsüne girmemek
  için kendi otomatik yenilemelerini `sessionStorage` içinde sayar (sayfa başına bir
  sayı ve bir zaman damgası). Bu değer tarayıcıdan dışarı çıkmaz ve sekme kapanınca
  silinir.
- **Takip yok, üçüncü taraf yok.** Challenge sayfası yalnızca powgate'in
  `/.powgate/` altındaki kendi dosyalarını yükler: CDN yok, web fontu yok, analitik
  yok, harici bir CAPTCHA hizmeti yok. powgate veritabanı tutmaz; token ya da IP
  bloğu başına tutulan hız sınırı sayaçları kısa süre bellekte kalır.

Hukuki tavsiye değil, yalnızca bağlam olarak: takip ve üçüncü taraf isteği içermeyen
tek bir zorunlu güvenlik çerezini KVKK ya da AB'nin GDPR'ı gibi veri koruma
kuralları karşısında açıklamak genellikle kolaydır. Kendi yükümlülüklerinizi kontrol
edin; özellikle ön proxy'nizin ve uygulamanızın IP adresi içeren erişim loglarını.

## Anubis ile karşılaştırma

Techaro'nun geliştirdiği [Anubis](https://github.com/TecharoHQ/anubis), en bilinen
açık kaynaklı proof-of-work koruma aracıdır: asıl olarak yapay zekâ botlarını
(scraper) küçük sitelerden uzak tutmak için yapılmış, olgun ve yaygın kullanılan bir
proje. powgate bununla ilişkili ama farklı bir sorunu çözer ve varsayılanları
farklıdır:

|                       | powgate                                                       | Anubis                                                        |
|-----------------------|---------------------------------------------------------------|---------------------------------------------------------------|
| Varsayılan davranış   | şeffaf; yalnızca trafik saldırıya benzerken (`auto`) ya da her zaman (`always`) challenge gösterir | bir bot politikasına göre challenge gösterir; varsayılan politika tarayıcıya benzeyen her istemciye challenge gösterir |
| Neye göre karar verir | yerleşik: proxy'lenen trafiğin istek ve upstream `404` hızları, site ve rota başına, seviyeler ve histerezisle | User-Agent, yol, başlıklar ve ifadeler (expression) üzerine politika kuralları, ağırlıklar ve eşiklerle; ifadeler sistemin yük ortalamasını (load average) da kullanabilir (varsayılan politikada bu kurallar yorum satırı olarak gelir) |
| Challenge             | 4 bulmacaya bölünmüş SHA-256 proof-of-work                    | SHA-256 proof-of-work ve meta-refresh challenge dahil birkaç yöntem |
| Durum                 | HMAC ile imzalı challenge ve tokenlar, bellekte sayaçlar; kurulacak bir şey yok | geçici veriler için bir depolama altyapısı: varsayılan olarak bellek; ya da bbolt, S3 uyumlu depolama veya Valkey |
| Entegrasyon           | reverse proxy                                                 | reverse proxy ya da proxy'nizin yanında subrequest kimlik doğrulaması |
| Dil ve lisans         | Rust, MIT                                                     | Go, MIT                                                       |
| Olgunluk              | v0.1, deneysel                                                | olgun ve yaygın kullanımda                                    |

Zengin bir politika diliyle sürekli açık bir bot filtresi istiyorsanız Anubis daha
kapsamlı ve kendini kanıtlamış bir seçimdir. powgate başka bir dengeyi hedefler:
saldırı başlayana kadar kimsenin korunduğunu fark etmediği, instance'lar arasında
bir anahtardan başka hiçbir şeyin paylaşılmadığı bir site. (Karşılaştırma Aralık
2026 itibarıyladır; güncelliğini yitirmiş ya da haksız bir şey görürseniz lütfen bir
issue açın.)

## Yol haritası

v0.1 sonrası için fikirler; belirli bir sırası yok ve söz değildir:

- ForwardAuth / `auth_request` modu (powgate'in bir proxy'nin yanında
  çalışabilmesi için)
- WebAssembly çözücü ve seçenek olarak belleği yoğun kullanan bulmacalar (Argon2 ya
  da scrypt)
- Prometheus `/metrics` ucu
- upstream gecikmesine ve `5xx` yanıt oranına göre tetikleme
- arama motoru adres listeleri (Google, Bing) ve ters DNS doğrulaması
- rustls ve ACME ile yerleşik TLS
- upstream için eşzamanlılık sınırı (yük atma / load shedding)
- anahtar rotasyonu

## Katkı, güvenlik ve lisans

- Katkılarınızı bekliyoruz; [CONTRIBUTING.md](CONTRIBUTING.md) (İngilizce) geliştirme
  ortamını ve CI'ın çalıştırdığı kontrolleri anlatır. Değişiklikler
  [CHANGELOG.md](CHANGELOG.md) dosyasında listelenir.
- Güvenlik açıklarını lütfen herkese açık issue'larda değil, [SECURITY.md](SECURITY.md)
  dosyasında anlatıldığı gibi gizli olarak bildirin.
- powgate [MIT Lisansı](LICENSE) ile lisanslanmıştır.
