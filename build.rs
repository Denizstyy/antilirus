//! Kuralları XOR ile gizleyerek gömer. Yoksa hem kendi programımız hem de
//! başka antivirüsler, içindeki imza metinleri yüzünden alarm verir.
use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=kurallar/temel.kural");
    let data = fs::read("kurallar/temel.kural").expect("kurallar/temel.kural okunamadı");
    let masked: Vec<u8> = data.iter().map(|b| b ^ 0xA7).collect();
    let out = env::var("OUT_DIR").expect("OUT_DIR yok");
    fs::write(Path::new(&out).join("kurallar.bin"), masked).expect("kurallar yazılamadı");
}
