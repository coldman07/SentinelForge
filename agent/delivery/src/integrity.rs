//! Installer-managed, administrator-protected executable pin. This check
//! complements OS access control; the process cannot defend against a hostile OS.
use aws_lc_rs::digest::{SHA256, digest};
use std::{
    env, fs,
    io::{self, Write},
    path::Path,
};

fn verify(pin: &Path, exe: &Path) -> io::Result<()> {
    if pin.is_symlink() || exe.is_symlink() || !pin.is_absolute() || fs::metadata(pin)?.len() > 1024
    {
        return Err(io::Error::other("invalid agent pin or executable path"));
    }
    let record: serde_json::Value = serde_json::from_slice(&fs::read(pin)?)?;
    let hash = digest(&SHA256, &fs::read(exe)?);
    use std::fmt::Write;
    let expected = hash.as_ref().iter().fold(String::new(), |mut s, b| {
        write!(&mut s, "{b:02x}").unwrap();
        s
    });
    if record["sha256"] != expected || record["version"] != super::version() {
        return Err(io::Error::other(
            "installed sensor differs from the approved version or digest",
        ));
    }
    Ok(())
}

pub(super) fn verify_installed() -> io::Result<()> {
    if let Some(file) = env::var_os("SF_AGENT_PIN_FILE") {
        verify(Path::new(&file), &env::current_exe()?)?;
    }
    Ok(())
}

pub(super) fn signal_ready() -> io::Result<()> {
    if env::var_os("SF_AGENT_PIN_FILE").is_none() {
        return Ok(());
    }
    if let Some(file) = env::var_os("SF_SPOOL_PATH") {
        let marker = Path::new(&file).with_file_name("sensor.ready");
        if marker == Path::new(&file) {
            return Err(io::Error::other("reserved readiness filename"));
        }
        match fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut output = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(marker)?;
        writeln!(output, "{} {}", std::process::id(), super::version())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pin_binds_the_installed_version_and_bytes() {
        let root = env::temp_dir().join(format!("sf-integrity-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let exe = root.join("sensor");
        let pin = root.join("agent.json");
        fs::write(&exe, b"abc").unwrap();
        assert!(verify(&pin, &exe).is_err());
        let mut record = serde_json::json!({"version":crate::version(),"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"});
        fs::write(&pin, record.to_string()).unwrap();
        verify(&pin, &exe).unwrap();
        fs::write(&exe, b"altered").unwrap();
        assert!(verify(&pin, &exe).is_err());
        fs::write(&exe, b"abc").unwrap();
        record["version"] = "v0.0.1".into();
        fs::write(&pin, record.to_string()).unwrap();
        assert!(verify(&pin, &exe).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
