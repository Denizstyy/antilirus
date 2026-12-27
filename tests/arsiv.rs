//! Arşiv taraması. Örnekler standart araçlarla (gzip, xz, zstd, bzip2, 7z, zip, tar) üretilmiş
//! küçük, zararsız dosyalardır; içlerinde ayrılmış bir test adresi (203.0.113.5) vardır.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const TAR_GZ: &str = "\
    1f8b08000000000002ffedd6c16a843010c6f19c7d8a94c2de3633b346bd491fc097885ba9621b17634ae9d3d7eda1d4b27b540a7ebfcb845cc39f49\
    ddf8ee38f4d14c1f935a09cf726bbfe7ecef64965fe7ebbdb0d85c69561b886172a3d66aa7de9ab175b54b14ec9221434fd5e05faacef72bf67fa3fb\
    9fe6a59065ff5c149955ba42ffab3b0f3dc5cfe8a97f756118b7187134a14579fb79ff6bd44596dddfffb95df69fca29c7fedfc4e303d59da7d026b5\
    0bad3e76ba3c687a6ede693a5fe8c4a96123929a8cec4c737910fc150000000000000000000000000000fea12f359e3d7500280000\
";
const TAR_XZ: &str = "\
    fd377a585a000004e6d6b4460200210116000000742fe5a3e027ff00e15d0031194a21609dc8d834a1e5e2924baa63e1d91b783f9dc68dc5a47a80b3\
    63b946c9aa655be999901f2c95cde4c800e9d5e81def341e43a7b3f08745fd4aab16960654eee8f4bf3da92c79d365bf3aeef6da3e359ae975a96589\
    e76439c31952b2221a524e7a63d436f1ec34a2b16a3ac35327f9f76344eea4f9dddcb8fe44b967609e8c13c2bb00dce8889084f3c58f5545446872bb\
    47b114864adc2795a975cd4aeb9042bdef48d2be988c2ab3113d6d31ae524f044827e8bbd17f731a2e726a5f429c36567862b2a3c175e9b7ae006457\
    bb79dc006e0346420e6f315c08921b0000000000394031cdbddf83900001fd0180500000216fdcd6b1c467fb020000000004595a\
";
const TAR_ZST: &str = "\
    28b52ffd0468f50500f2891f1870790378e24b29583d942a1dddae729198329b3afeefbea43e20edfeff193ec3fdf533ba608bc138731a7603e222c2\
    41542e004479460b07422cdcf8d8101e107d57bd2a2a278967dd2a4b15a3b87d781ced8777af3423e5999592f0e3b7805c247439d43a77498cd66db7\
    f1bdbdb7b7bdf73ff6621af6aa5411d17496172070292823e9d13b683d18fb1744856403a81279dc590184014d4121ad6a41d30ac6d438809c4060d7\
    9c14bd7ae8290e920f5416940053004b93f802ff309c0b\
";
const TAR_BZ2: &str = "\
    425a68393141592653597c8502240000d4dfc1ce906903ff8140040c007eefdf500200020006083000dad611a9a53ca7a9b49ea034037aa681903688\
    7a8565321a00000119a0009a6092526d47904006834068001a69c3bdeced612a6a9a66484cf042283312b5110b2c91df51170421810e2c7ce3d03a30\
    8ad5abf213992e09054f721c685a3d8442d2500157a118913200071200060de1110014424a1ef950662158a864a511ae11f82229a663bc9ad9b1c1cd\
    5cd053cfdd8c05e2ab01da44074ae4f97672dd7dd57d1ce2b6c4eb20093354094dd0eceae2ac9649c12b58d3de093f7cce424e5f9ea374f60d628c86\
    481a5083f8bb9229c28483e4281120\
";
const YEDI_ZIP: &str = "\
    377abcaf271c00045f2c5903b0000000000000002000000000000000a0b2516a01003b6d6572686162610a23212f62696e2f73680a62617368202d69\
    203e26202f6465762f7463702f3230332e302e3131332e352f3434343420303e26310a000000813307ae0fd1f2fbfd40c090d2ff7d694d82b19f2e29\
    e53a29f03befd42e655c6c0bc316a24d64273d4b4789f71446c2b1dc35683a7a704fbbacd69aa43f60031ae3c3f9c1fcc00fde023ace2ef780531ec3\
    1c19e07591c0a28931b3d724bb2bddb573da5d3e2547f0140000000017064001097000070b01000123030101055d001000000c7e0a019573be7e0000\
";
const ZIP: &str = "\
    504b030414000000080009899b5d178958970d000000a00000000a0000006e6f746c61722e747874cb4d2dca484c4a54c81da43400504b0304140000\
    00080009899b5ddb5164ce3e000000260100000a000000616c742f6b75722e73685356d44fcaccd32fcee04a4a2cce50d0cd54b05353d04f492dd32f\
    492ed0373230d633d0333434d633d537010205033b35432e658594fc9cf4d211440200504b0102140314000000080009899b5d178958970d000000a0\
    0000000a00000000000000000000008001000000006e6f746c61722e747874504b0102140314000000080009899b5ddb5164ce3e000000260100000a\
    0000000000000000000000800135000000616c742f6b75722e7368504b05060000000002000200700000009b0000000000\
";
const DEB: &str = "\
    213c617263683e0a64656269616e2d62696e617279202020302020202020202020202020302020202020302020202020313030363434202034202020\
    202020202020600a322e300a646174612e7461722e787a20202020203020202020202020202020203020202020203020202020203130303634342020\
    32393220202020202020600afd377a585a000004e6d6b4460200210116000000742fe5a3e027ff00e15d0031194a21609dc8d834a1e5e2924baa63e1\
    d91b783f9dc68dc5a47a80b363b946c9aa655be999901f2c95cde4c800e9d5e81def341e43a7b3f08745fd4aab16960654eee8f4bf3da92c79d365bf\
    3aeef6da3e359ae975a96589e76439c31952b2221a524e7a63d436f1ec34a2b16a3ac35327f9f76344eea4f9dddcb8fe44b967609e8c13c2bb00dce8\
    889084f3c58f5545446872bb47b114864adc2795a975cd4aeb9042bdef48d2be988c2ab3113d6d31ae524f044827e8bbd17f731a2e726a5f429c3656\
    7862b2a3c175e9b7ae006457bb79dc006e0346420e6f315c08921b0000000000394031cdbddf83900001fd0180500000216fdcd6b1c467fb02000000\
    0004595a\
";
const PAROLALI_ZIP: &str = "\
    504b030414000100080009899b5d178958970d000000a00000000a0000006e6f746c61722e747874cb4d2dca484c4a54c81da43400504b0304140001\
    00080009899b5ddb5164ce3e000000260100000a000000616c742f6b75722e73685356d44fcaccd32fcee04a4a2cce50d0cd54b05353d04f492dd32f\
    492ed0373230d633d0333434d633d537010205033b35432e658594fc9cf4d211440200504b0102140314000100080009899b5d178958970d000000a0\
    0000000a00000000000000000000008001000000006e6f746c61722e747874504b0102140314000100080009899b5ddb5164ce3e000000260100000a\
    0000000000000000000000800135000000616c742f6b75722e7368504b05060000000002000200700000009b0000000000\
";
/// Satırlara bölünmüş base64 içinde gzip.
const GIZLI: &str = "\
H4sIAAAAAAAC/1NW1E/KzNMvzuBKSizOUNDNVLBTU9BPSS3TL0ku0DcyMNYz0DM0NNYz1TcBAgUD
OzVDLkUlZRVVNXUNTS1tHV09fQNDI2MTUzNzC0sraxtbO3sHRydnF1c3dw9PL28fXz//gMCg4JDQ
sPCIyKjomNi4+ITEpOSU1LT0jMys7JzcvPyCwqLiktKy8orKquqa2joAMrUDmZIAAAA=
";

fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes().chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect()
}

fn dir(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn scan(args: &[&str], path: &Path) -> (i32, String) {
    let home = path.parent().unwrap().join("ev");
    let out = Command::new(env!("CARGO_BIN_EXE_antilirus")).arg("tara").args(args).arg(path).env("HOME", home).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn every_format_is_opened() {
    let d = dir("arsiv-bicim");
    for (name, data) in [("a.tar.gz", TAR_GZ), ("a.tar.xz", TAR_XZ), ("a.tar.zst", TAR_ZST), ("a.tar.bz2", TAR_BZ2), ("a.7z", YEDI_ZIP), ("a.zip", ZIP), ("a.deb", DEB)] {
        let path = d.join(name);
        fs::write(&path, bytes(data)).unwrap();
        let (code, out) = scan(&[], &path);
        assert_eq!(code, 1, "{name}: {out}");
        assert!(out.contains("Betik.TersKabuk.Bash") && out.contains("kur.sh: "), "{name}: {out}");
        assert!(!out.contains("beni-oku") && !out.contains("bir bölümü"), "{name}: {out}");
    }
}

#[test]
fn broken_and_locked_archives_are_reported_as_partial() {
    let d = dir("arsiv-bozuk");
    let zip = bytes(ZIP);
    // Dizini kesilmiş arşivde bile dosyalar bulunur.
    let directory = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    fs::write(d.join("kesik.zip"), &zip[..directory]).unwrap();
    let (code, out) = scan(&["--ayrintili"], &d.join("kesik.zip"));
    assert!(code == 1 && out.contains("[kısmen incelendi]"), "{out}");

    fs::write(d.join("parolali.zip"), bytes(PAROLALI_ZIP)).unwrap();
    let (code, out) = scan(&["--ayrintili"], &d.join("parolali.zip"));
    assert!(code == 0 && out.contains("[kısmen incelendi]"), "{out}");

    for data in [TAR_GZ, TAR_XZ, TAR_ZST, TAR_BZ2, YEDI_ZIP, ZIP, DEB].map(bytes) {
        for end in 0..data.len() {
            antilirus::archive::open("x", &data[..end], &mut Default::default(), &mut |_, _| {});
        }
    }
}

#[test]
fn archives_are_not_quarantined_by_themselves() {
    let d = dir("arsiv-karantina");
    let path = d.join("yedek.zip");
    fs::write(&path, bytes(ZIP)).unwrap();
    let (code, out) = scan(&["--karantina"], &path);
    assert!(code == 1 && out.contains("yerinde bırakıldı"), "{out}");
    assert!(path.exists());
}

#[test]
fn wrapped_and_compressed_payload_in_script() {
    let d = dir("arsiv-betik");
    let path = d.join("x.sh");
    fs::write(&path, format!("#!/bin/sh\nX=\"{GIZLI}\"\necho \"$X\"\n")).unwrap();
    let (code, out) = scan(&[], &path);
    assert!(code == 1 && out.contains("Betik.TersKabuk.Bash"), "{out}");
}
