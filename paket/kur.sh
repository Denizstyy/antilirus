#!/bin/sh
# Debian ve Ubuntu dışındaki sistemler için kurulum. Debian tabanlıysa .deb kullan.
#   sudo ./kur.sh          kurar
#   sudo ./kur.sh kaldir   kaldırır (karantinadaki dosyalar kalır)
set -eu

[ "$(id -u)" -eq 0 ] || { echo "sudo ile çalıştır: sudo $0" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
files="usr/bin/antilirus
usr/bin/antilirus-pencere
usr/lib/systemd/system/antilirus.service
usr/lib/systemd/system/antilirus-guncelle.service
usr/lib/systemd/system/antilirus-guncelle.timer
usr/share/applications/org.antilirus.Pencere.desktop
usr/share/icons/hicolor/scalable/apps/antilirus.svg
usr/share/polkit-1/actions/org.antilirus.policy
usr/share/doc/antilirus/README.md
usr/share/doc/antilirus/copyright
etc/xdg/autostart/antilirus-bildirim.desktop"

case "${1:-kur}" in
kur)
    if command -v dpkg >/dev/null 2>&1 && dpkg -s antilirus >/dev/null 2>&1; then
        echo "AntiLiRus zaten .deb paketiyle kurulu." >&2
        exit 1
    fi
    for f in $files; do
        mode=644
        case $f in usr/bin/*) mode=755 ;; esac
        # Çalışan programın üzerine yazılamaz; önce yanına yazılıp yerine taşınır.
        install -D -m "$mode" "$here/kok/$f" "/$f.yeni"
        mv -f "/$f.yeni" "/$f"
    done
    # 0.4.0 ve öncesindeki ad.
    rm -f /usr/share/applications/antilirus.desktop
    # Eski simge önbelleği yeni simgeyi gizler.
    gtk-update-icon-cache -qtf /usr/share/icons/hicolor 2>/dev/null || true
    update-desktop-database -q 2>/dev/null || true
    install -d -m 755 /var/lib/antilirus
    # Olay kaydını yönetici grubu okuyabilsin.
    group=root
    for g in adm wheel; do
        if getent group "$g" >/dev/null; then group=$g; break; fi
    done
    install -d -m 2750 -g "$group" /var/log/antilirus
    systemctl daemon-reload || true
    systemctl enable --now antilirus-guncelle.timer || true
    systemctl try-restart antilirus.service || true
    echo "Kuruldu. Uygulama menüsünden AntiLiRus'u aç ya da: antilirus yardim"
    echo "Pencere için python3-gobject ve GTK 3 gerekir."
    ;;
kaldir)
    systemctl disable --now antilirus.service antilirus-guncelle.timer || true
    for f in $files; do rm -f "/$f"; done
    systemctl daemon-reload || true
    echo "Kaldırıldı. Karantina ve kayıtlar /var/lib/antilirus ile /var/log/antilirus içinde duruyor."
    ;;
*)
    echo "kullanım: $0 [kur | kaldir]" >&2
    exit 1
    ;;
esac
