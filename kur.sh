#!/bin/sh
# AntiLiRus'un son sürümünü GitHub'dan indirip kurar.
#   curl -fsSL https://raw.githubusercontent.com/Denizstyy/antilirus/main/kur.sh | sudo sh
#   curl -fsSL https://raw.githubusercontent.com/Denizstyy/antilirus/main/kur.sh | sudo sh -s kaldir
set -eu

base=https://github.com/Denizstyy/antilirus/releases/latest/download

fail() {
    echo "AntiLiRus: $1" >&2
    exit 1
}

fetch() {
    curl -fsSL --proto '=https' --retry 3 -o "$2" "$base/$1" || fail "$1 indirilemedi"
}

# Adı verilen uzantıyla biten paketi indirir ve özetini denetler.
package() {
    fetch SHA256SUMS "$work/SHA256SUMS"
    file=$(awk -v end="$1" 'substr($2, length($2) - length(end) + 1) == end { print $2; exit }' "$work/SHA256SUMS")
    case $file in '' | */*) fail "sürümde $1 paketi yok" ;; esac
    echo "İndiriliyor: $file"
    fetch "$file" "$work/$file"
    (cd "$work" && grep -F "  $file" SHA256SUMS | sha256sum -c --quiet -) || fail "indirilen paket bozuk"
}

generic() {
    package .tar.gz
    tar -C "$work" -xzf "$work/$file"
    sh "$work/${file%.tar.gz}/kur.sh" "$1"
}

# Bütün iş bir işlevde: yarım inen betik hiçbir şey çalıştırmaz.
main() {
    [ "$(id -u)" -eq 0 ] || fail "yönetici yetkisi gerekiyor, komutu 'sudo sh' ile çalıştır"
    command -v curl >/dev/null || fail "curl kurulu değil"
    [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || fail "şimdilik yalnızca 64 bit Intel/AMD Linux destekleniyor"
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    # apt indirme kullanıcısı paketi okuyabilsin.
    chmod 755 "$work"

    debian=
    if command -v apt-get >/dev/null && command -v dpkg >/dev/null; then debian=1; fi
    case "${1:-kur}" in
    kur)
        if [ -z "$debian" ]; then
            generic kur
            return
        fi
        package .deb
        export DEBIAN_FRONTEND=noninteractive
        apt-get install -y "$work/$file" </dev/null || {
            apt-get update </dev/null
            apt-get install -y "$work/$file" </dev/null
        }
        echo "Kuruldu. Uygulama menüsünden AntiLiRus'u aç."
        ;;
    kaldir)
        if [ -n "$debian" ]; then apt-get remove -y antilirus </dev/null; else generic kaldir; fi
        ;;
    *) fail "bilinmeyen seçenek: $1 (kur ya da kaldir)" ;;
    esac
}

main "$@"
