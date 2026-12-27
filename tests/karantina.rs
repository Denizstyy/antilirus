//! Karantinanın veri kaybetmediğini ve yönlendirilemediğini sınar.

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use antilirus::quarantine::{keep_reason, Store};

fn dir(name: &str) -> (PathBuf, Store) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("ev")).unwrap();
    let store = Store::at(root.join("depo"));
    (root.join("ev"), store)
}

fn stored_files(store: &Store) -> usize {
    fs::read_dir(store.dir()).map_or(0, |d| d.count())
}

#[test]
fn round_trip_is_exact() {
    let (home, store) = dir("k-tur");
    let file = home.join("tuhaf\n\"ad\"");
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&file, &data).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o751)).unwrap();
    let mtime = fs::metadata(&file).unwrap().mtime();

    let entry = store.add(&file, None, "Deneme").unwrap();
    assert!(!file.exists());
    assert_eq!(store.list().unwrap(), std::slice::from_ref(&entry));
    for f in fs::read_dir(store.dir()).unwrap().flatten() {
        assert_eq!(f.metadata().unwrap().mode() & 0o777, 0o600);
        assert!(!fs::read(f.path()).unwrap().windows(64).any(|w| w == &data[..64]), "içerik açık saklanmamalı");
    }
    assert_eq!(fs::metadata(store.dir()).unwrap().mode() & 0o777, 0o700);

    assert_eq!(store.restore(&entry.id, None).unwrap(), file);
    let meta = fs::metadata(&file).unwrap();
    assert_eq!(fs::read(&file).unwrap(), data);
    assert_eq!((meta.mode() & 0o7777, meta.mtime()), (0o751, mtime));
    assert!(store.list().unwrap().is_empty());
    assert!(store.allowed().unwrap().contains(&entry.sha256));
}

#[test]
fn failures_leave_the_original_alone() {
    let (home, store) = dir("k-hata");
    let file = home.join("a");
    fs::write(&file, "içerik").unwrap();
    assert!(store.add(&file, Some("başka özet"), "x").is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "içerik");
    assert_eq!(stored_files(&store), 0);

    symlink(&file, home.join("bag")).unwrap();
    assert!(store.add(&home.join("bag"), None, "x").is_err());
    assert!(store.add(&home, None, "x").is_err());
    assert!(file.exists());
}

#[test]
fn restore_never_overwrites_or_follows_links() {
    let (home, store) = dir("k-geri");
    let file = home.join("alt/a");
    fs::create_dir(home.join("alt")).unwrap();
    fs::write(&file, "zararlı").unwrap();
    let id = store.add(&file, None, "x").unwrap().id;

    fs::write(&file, "yeni").unwrap();
    assert!(store.restore(&id, None).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "yeni");

    // Klasör, başka bir yeri gösteren bağla değiştirilirse oraya yazılmaz.
    fs::remove_dir_all(home.join("alt")).unwrap();
    fs::create_dir(home.join("hedef")).unwrap();
    symlink(home.join("hedef"), home.join("alt")).unwrap();
    assert!(store.restore(&id, None).is_err());
    assert!(!home.join("hedef/a").exists());

    let other = home.join("hedef/b");
    assert_eq!(store.restore(&id, Some(&other)).unwrap(), other);
    assert_eq!(fs::read_to_string(&other).unwrap(), "zararlı");
}

#[test]
fn damaged_copy_is_not_restored() {
    let (home, store) = dir("k-bozuk");
    let file = home.join("a");
    fs::write(&file, "içerik").unwrap();
    let id = store.add(&file, None, "x").unwrap().id;
    fs::write(store.dir().join(format!("{id}.veri")), "bozuk").unwrap();
    assert!(store.restore(&id, None).is_err());
    assert!(!file.exists());
    assert_eq!(store.list().unwrap().len(), 1);
    store.delete(&id).unwrap();
    assert_eq!(stored_files(&store), 0);
    assert!(store.delete("../../x").is_err());
}

#[test]
fn system_and_session_files_are_kept() {
    for path in ["/usr/bin/x", "/etc/cron.d/x", "/lib/x", "/home/a/.bashrc"] {
        assert!(keep_reason(Path::new(path), None).is_some(), "{path}");
    }
    for path in ["/home/a/İndirilenler/x", "/tmp/x", "/usr/local/bin/x", "/opt/x"] {
        assert!(keep_reason(Path::new(path), None).is_none(), "{path}");
    }
}
