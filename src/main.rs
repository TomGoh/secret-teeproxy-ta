mod ta_heap;
mod tipc;
mod tipc_io;

use secret_teeproxy_ta::{
    app::{App, StoreClient},
    gp::GpPersistence,
    store::Vault,
};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    thread,
};

const FRESH_VOLUME_PROOF: &str = "/tmp/lsp-fresh-volume.ready";
const FRESH_VOLUME_CONTENTS: &[u8] = b"vdc-zero-formatted\n";

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    ServeTipc,
    VerifyExistingVault,
    InitializeFreshVault,
}

impl Mode {
    fn parse(first: Option<&str>, extra: bool, manager_spawn: bool) -> Result<Self, String> {
        if extra || manager_spawn {
            return Err("LSP_TIPC_MODE_REJECTED".into());
        }
        match first {
            Some("--serve-tipc") => Ok(Self::ServeTipc),
            Some("--verify-existing-vault") => Ok(Self::VerifyExistingVault),
            Some("--initialize-fresh-vault") => Ok(Self::InitializeFreshVault),
            _ => Err("LSP_TIPC_MODE_REQUIRED".into()),
        }
    }
}

fn claim_fresh_volume() -> Result<(), String> {
    let mounts = fs::read_to_string("/proc/mounts").map_err(|error| error.to_string())?;
    let mounted = |path| {
        mounts.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some("/dev/vdc")
                && fields.next() == Some(path)
                && fields.next() == Some("ext4")
                && fields
                    .next()
                    .is_some_and(|flags| flags.split(',').any(|flag| flag == "rw"))
        })
    };
    let source = fs::metadata("/data/gp-reefs").map_err(|error| error.to_string())?;
    let target = fs::metadata("/tee").map_err(|error| error.to_string())?;
    if !mounted("/data") || !mounted("/tee") || source.ino() != target.ino() {
        return Err("LSP_FRESH_VOLUME_MOUNT_MISMATCH".into());
    }

    let mut proof = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(FRESH_VOLUME_PROOF)
        .map_err(|_| "LSP_FRESH_VOLUME_PROOF_REQUIRED".to_owned())?;
    let metadata = proof.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() != FRESH_VOLUME_CONTENTS.len() as u64
    {
        return Err("LSP_FRESH_VOLUME_PROOF_INVALID".into());
    }
    let mut contents = [0; FRESH_VOLUME_CONTENTS.len()];
    proof
        .read_exact(&mut contents)
        .map_err(|error| error.to_string())?;
    if contents != FRESH_VOLUME_CONTENTS {
        return Err("LSP_FRESH_VOLUME_PROOF_INVALID".into());
    }
    fs::remove_file(FRESH_VOLUME_PROOF).map_err(|error| error.to_string())
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    let mode = Mode::parse(
        first.as_deref(),
        args.next().is_some(),
        std::env::var_os("XTEE_TA_INSTANCE_ID").is_some(),
    )?;
    if mode == Mode::ServeTipc {
        let store = StoreClient::start(
            || {
                let persistence = GpPersistence::open(false)?;
                let id = persistence.vault_id();
                Ok((persistence, id))
            },
            false,
        )?;
        println!("LSP_VAULT_READY result=ALREADY_READY");
        return tipc::run(App::new(store)).map_err(|error| error.to_string());
    }
    thread::Builder::new()
        .name("lsp-vault-verify".into())
        .spawn(move || {
            if mode == Mode::InitializeFreshVault {
                // Only the trusted first-format helper can grant this
                // single-use boot-local proof after checking the whole disk.
                claim_fresh_volume()?;
                let persistence = GpPersistence::open(true)?;
                let id = persistence.vault_id();
                drop(Vault::initialize(persistence, id).map_err(|error| error.to_string())?);
                println!("LSP_VAULT_READY result=INITIALIZED");
            } else {
                drop(
                    Vault::from_storage(GpPersistence::open(false)?)
                        .map_err(|error| error.to_string())?,
                );
                println!("LSP_VAULT_READY result=ALREADY_READY");
            }
            Ok(())
        })
        .map_err(|error| error.to_string())?
        .join()
        .map_err(|_| "LSP_VAULT_VERIFICATION_THREAD_FAILED".to_owned())?
}

fn main() {
    if let Err(error) = run() {
        eprintln!("LSP startup failed: {error}");
        std::process::exit(1);
    }
}

// rust-libutee invokes this hook before its fallback spin on a fatal GP API
// error. The TIPC supervisor owns process restart and the next vault readback.
#[unsafe(no_mangle)]
pub extern "C" fn xtee_ta_panic_notify(_panic_code: u32) {
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::Mode;

    #[test]
    fn legacy_or_ambiguous_arguments_cannot_select_a_vault_mode() {
        for mode in [
            "--serve-tipc",
            "--verify-existing-vault",
            "--initialize-fresh-vault",
        ] {
            assert!(Mode::parse(Some(mode), false, false).is_ok());
            assert!(Mode::parse(Some(mode), false, true).is_err());
            assert!(Mode::parse(Some(mode), true, false).is_err());
        }
        assert!(Mode::parse(None, false, false).is_err());
        assert!(Mode::parse(Some("--ensure-vault-initialized"), false, false).is_err());
    }
}

include!(concat!(env!("OUT_DIR"), "/user_ta_header.rs"));
