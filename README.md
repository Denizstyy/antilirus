# AntiLiRus

Linux için sıfırdan yazılmış antivirüs. Hazır tarama motoru ya da dış
kütüphane kullanmaz. Tarama motoru, sistem denetimi, karantina ve
canlı koruma ve masaüstü penceresi hazır. Yeni bir projedir ve gerçek zararlı
örnekleriyle sınanmadı; tek korumanız olmasın.

## Kurulum

    curl -fsSL https://raw.githubusercontent.com/Denizstyy/antilirus/main/kur.sh | sudo sh

Aynı komut yeni sürüme günceller. Kaldırmak için sonuna `-s kaldir` ekleyin.
Betik son sürümü bu deponun
[paketler](https://github.com/Denizstyy/antilirus/tree/paketler) dalından indirir ve
SHA-256 özetini denetler. Şimdilik yalnızca 64 bit Intel/AMD (x86_64) desteklenir.
Debian ve Ubuntu tabanlı sistemlerde `.deb`, diğerlerinde `.tar.gz` kurulur;
diğerlerinde systemd, GTK 3 ve python3-gobject gerekir.

Paketleri kaynaktan üretmek için: `./paket/paketle.sh`.

Canlı koruma kurulumda kapalıdır. Pencereden ya da şöyle açılır:

    sudo systemctl enable --now antilirus

## Zararlı listesi

Bilinen zararlıların listesi abuse.ch MalwareBazaar'dan gelir ve kişisel,
ücretsiz bir anahtar ister (https://auth.abuse.ch). Anahtar girilince liste her
gün kendiliğinden güncellenir:

    sudo antilirus anahtar
    sudo antilirus guncelle

## Derleme ve kullanım

    cargo build --release
    ./target/release/antilirus tara ~/İndirilenler
    sudo ./target/release/antilirus tara /
    sudo ./target/release/antilirus sistem --ayrintili

    sudo ./target/release/antilirus koru

`--karantina` verilmedikçe hiçbir dosya yerinden oynatılmaz. Diğer seçenekler için:
`antilirus yardim`.

## Nasıl karar verir

Her işaretin bir puanı vardır. Toplam 100 ve üstü **zararlı**, 50-99 **şüpheli**
sayılır. Daha düşük puanlar yalnızca `--ayrintili` ile görünür.

- **İmzalar:** `kurallar/temel.kural` içindeki desenler ve `--ozetler` ile
  verilen SHA-256 listesi.
- **Programlar (ELF):** paketleme, sonradan eklenmiş kod, geçersiz başlangıç
  adresi, geçici klasörden kütüphane yükleme, dosya gizleyen işlev kancaları.
- **Betikler:** ters kabuk, indirip çalıştırma, gizlenmiş komutlar, iz silme.
  base64 ve `\xNN` ile gizlenmiş, istenirse gzip'li içerik açılıp yeniden incelenir.
- **Arşivler:** zip (jar, docx, apk dahil), 7z, tar, gzip, bzip2, xz, zstd ve
  deb dosyalarının içi, iç içe olsalar da açılıp aynı yollarla incelenir. Arşiv,
  içindeki en kötü dosya kadar kötü sayılır; puanlar dosyalar arasında toplanmaz.
- **Konum:** sahte uzantı, geçici klasörde gizli program, setuid root.

Yalnızca şüpheli olan bir dosya paket kaydıyla (dpkg, pacman, rpm) birebir uyuşuyorsa bulgu sayılmaz
(libasan gibi geliştirici araçları).

## `sistem` neye bakar

- **Süreçler:** ters kabuk, bellekten ya da geçici klasörden çalışma, kendi
  dosyasını silme, çekirdek süreci taklidi, zorla yüklenen kütüphane, listeden
  gizlenmiş süreçler.
- **Ağ:** açık portlar ve sahipleri, madenci portları, ham paket soketleri.
- **Çekirdek:** gizlenmiş modüller, bilinen rootkitler, dosya ve bağlantı
  gizleyen işlev kancaları, gizli klasörler, `/dev` içine saklanan dosyalar.
- **Açılış:** systemd, cron, autostart, kabuk ayarları, udev,
  `/etc/ld.so.preload` ve başlattıkları programlar.
- **Hesaplar:** ikinci root, parolasız hesap, SSH anahtarları ve ayarları.
- **Sistem programları:** kritik dosyaların paket kaydıyla karşılaştırılması.

## Karantina

`tara --karantina` ve `koru --karantina` yalnızca **zararlı** kararı verilen
dosyaları alır. Sistem klasörlerindeki, paketlere ait ve oturum ayarı olan
dosyalar yerinde bırakılıp bildirilir. İçinde zararlı bulunan arşive de
dokunulmaz, çünkü başka dosyalarınız da olabilir. Dosya önce şifresiz ama çalışamaz biçimde
kopyalanır, kopya doğrulanır, asıl dosya en son kaldırılır.

    antilirus karantina
    antilirus karantina geri <numara>

Geri konan dosya güvenilir sayılır ve yeniden alınmaz. `sudo` ile alınanlar
`/var/lib/antilirus/karantina`, diğerleri `~/.local/share/antilirus/karantina`
içindedir.

## Canlı koruma

`sudo` ile (fanotify, Linux 5.0 ve üstü) bütün diskler izlenir ve zararlı program
başlamadan engellenir. Zararlı bulunan betik `bash dosya.sh` ile de açılamaz: yeni
yazılan her betik, taraması bitene dek bekletilir. Zararlıysa hiçbir program
okuyamaz; silebilir ya da karantinaya alabilirsiniz. Koruma açılırken
İndirilenler, Masaüstü ve geçici klasörler taranır, sistem de 15 dakikada bir
denetlenip yalnızca yeni bulgular bildirilir.

Bulgular `/var/log/antilirus/olaylar.log` dosyasına
yazılır ve masaüstünde bildirilir. `sudo` olmadan (inotify) İndirilenler, Masaüstü ve geçici
klasörler gibi yerler izlenir; engelleme yapılamaz.

## Bilinen sınırlar

- Koruma açılmadan önce, yukarıdaki klasörlerin dışına konmuş bir betik
  `bash betik.sh` ile çalıştırılırsa engellenmez; `tara` ile bulunur.
  `curl ... | sh` gibi diske yazılmayan kod da görülmez.
- Karantina çalışan süreci durdurmaz, numarasını bildirir.
- Canlı koruma açıkken `--karantina` kendiliğinden kullanılmaz; açmak için
  `paket/antilirus.service` içindeki nota bakın.

- Çekirdeğe yerleşmiş gelişmiş bir rootkit, çalışan sistemdeki her denetimi
  kandırabilir. Kesin sonuç için diski başka bir sistemden taramak gerekir.
- Sistem programları dpkg, pacman ve rpm (SQLite) kayıtlarıyla doğrulanır.
  openSUSE ve Alpine desteklenmez. pacman ve rpm desteği deneme kayıtlarıyla
  sınandı, kurulu bir Arch ya da Fedora'da değil. Kayıtlar aynı diskte durduğu
  için sonuç kesin kanıt değildir.
- Çekirdek denetimleri sahte sistem ağacında sınandı, gerçek rootkitle değil.

- Parolalı arşivler, rar ve PPMd ile sıkıştırılmış 7z açılmaz. Bir arşivden en çok 128 MB veri
  açılır; tamamı incelenemeyen dosyalar `--ayrintili` ile listelenir.
- 64 MB'den büyük dosyaların ilk 64 MB'si, betiklerin ilk 8 MB'si incelenir.
- Zararlı aile imzaları gerçek örneklerle sınanmadı; kanıtlanmış bir
  yakalama oranı yok.

## Testler

    cargo test

Örnekler zararsızdır ve test sırasında üretilir.

## Lisans

AntiLiRus, [GNU Genel Kamu Lisansı sürüm 3](LICENSE) (GPL-3.0) ile dağıtılır.
Hiçbir garanti verilmez.
