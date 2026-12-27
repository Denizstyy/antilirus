#!/bin/sh
# Durağan programı derler, .deb ve .tar.gz paketlerini üretir.
#   ./paket/paketle.sh [çıktı klasörü]
set -eu
cd "$(dirname "$0")/.."
out=${1:-target/paket}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
target=x86_64-unknown-linux-musl
cargo build --release --target "$target"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/deb
put() { install -D -m "$1" "$2" "$root/$3"; }
put 755 "target/$target/release/antilirus" usr/bin/antilirus
strip "$root/usr/bin/antilirus"
put 755 pencere/antilirus-pencere usr/bin/antilirus-pencere
put 644 pencere/org.antilirus.Pencere.desktop usr/share/applications/org.antilirus.Pencere.desktop
put 644 pencere/antilirus-bildirim.desktop etc/xdg/autostart/antilirus-bildirim.desktop
put 644 pencere/antilirus.svg usr/share/icons/hicolor/scalable/apps/antilirus.svg
put 644 paket/org.antilirus.policy usr/share/polkit-1/actions/org.antilirus.policy
for unit in antilirus.service antilirus-guncelle.service antilirus-guncelle.timer; do
    put 644 "paket/$unit" "usr/lib/systemd/system/$unit"
done
put 644 README.md usr/share/doc/antilirus/README.md
put 644 LICENSE usr/share/doc/antilirus/copyright

mkdir -p "$out"
name=antilirus-$version-linux-x86_64
mkdir "$work/$name"
cp -r "$root" "$work/$name/kok"
install -m 755 paket/kur.sh "$work/$name/kur.sh"
cp README.md LICENSE "$work/$name/"
tar -C "$work" --owner=0 --group=0 -czf "$out/$name.tar.gz" "$name"

mkdir -p "$root/DEBIAN" "$root/var/lib/antilirus"
(cd "$root" && find usr etc -type f -exec md5sum {} + >DEBIAN/md5sums)
echo /etc/xdg/autostart/antilirus-bildirim.desktop >"$root/DEBIAN/conffiles"
for script in postinst prerm postrm; do install -m 755 "paket/$script" "$root/DEBIAN/$script"; done
cat >"$root/DEBIAN/control" <<CONTROL
Package: antilirus
Version: $version
Architecture: amd64
Maintainer: AntiLiRus <antilirus@localhost>
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: python3, python3-gi, gir1.2-gtk-3.0
Recommends: curl, libnotify-bin, pkexec | policykit-1
Section: admin
Priority: optional
Description: Linux için sıfırdan yazılmış antivirüs
 Dosyaları, çalışan süreçleri, çekirdeği ve açılış kayıtlarını denetler.
 Canlı koruma zararlı programları başlamadan engeller.
CONTROL
dpkg-deb --root-owner-group --build "$root" "$out/antilirus_${version}_amd64.deb"
(cd "$out" && sha256sum "antilirus_${version}_amd64.deb" "$name.tar.gz" >SHA256SUMS)
