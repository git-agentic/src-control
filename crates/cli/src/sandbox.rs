//! Disposable jobs. The guest never mounts a host path or writes back into a checkout.
use anyhow::{ensure, Context, Result};
use scl_core::ObjectId;
use scl_crypto::signing::{sign_execution, verify_execution};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(clap::Args)]
pub(crate) struct Args {
    index: u32,
    #[arg(long)]
    session: Option<String>,
    /// Trusted local runtime image pinned by repository@sha256:digest.
    #[arg(long)]
    image: String,
    /// Total container lifetime, including checkout transfer.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u32).range(1..=600))]
    seconds: u32,
    /// Grant a named secret on descriptor 3. Repeat for more.
    #[arg(long)]
    secret: Vec<String>,
    /// V2 identity used to sign the receipt and authorize grants.
    #[arg(long)]
    identity: Option<PathBuf>,
    #[arg(last = true, required = true)]
    cmd: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Execution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<(String, usize)>,
    image: String,
    pub archive: String,
    command: Vec<String>,
    grants: Vec<String>,
    seconds: u32,
    pub exit: i32,
    pub output_hex: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    pub execution: Execution,
    signer: String,
    signature: String,
}

fn digest(execution: &Execution) -> Result<ObjectId> {
    Ok(ObjectId::of(&serde_json::to_vec(execution)?))
}

pub(crate) fn verify(path: &Path, trusted: &str) -> Result<()> {
    let receipt: Receipt = serde_json::from_reader(std::fs::File::open(path)?)?;
    receipt.check(trusted)?;
    println!("verified execution, exit {}", receipt.execution.exit);
    Ok(())
}

impl Receipt {
    pub fn check(&self, trusted: &str) -> Result<()> {
        let key = scl_crypto::SigPublicKey::from_key_string(trusted)?;
        let signature: [u8; 64] = hex::decode(&self.signature)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid signature size"))?;
        ensure!(
            self.signer == trusted
                && verify_execution(&key, digest(&self.execution)?.as_bytes(), &signature),
            "untrusted execution record"
        );
        Ok(())
    }
}

fn docker() -> Command {
    let mut cmd = Command::new("/usr/bin/docker");
    // Ignore host contexts, proxy injection and user config.
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir("/")
        .args(["--config", "/sys", "--host", "unix:///var/run/docker.sock"]);
    cmd
}

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker().args(["rm", "-f", &self.0]).output();
    }
}

fn bounded(cmd: &mut Command, input: &[u8], limit: u64) -> Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    let mut output = Vec::new();
    let mut control = Vec::new();
    let stderr = child.stderr.take().unwrap();
    std::thread::scope(|scope| -> Result<()> {
        let reader = scope.spawn(|| stderr.take(1024).read_to_end(&mut control));
        let writer = scope.spawn(move || stdin.write_all(input));
        let result = child
            .stdout
            .take()
            .unwrap()
            .take(limit + 1)
            .read_to_end(&mut output);
        if result.is_err() || output.len() as u64 > limit {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("sandbox stream failed or exceeded {limit} bytes");
        }
        if let Err(e) = writer.join().unwrap() {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e.into());
            }
        }
        reader.join().unwrap()?;
        Ok(())
    })?;
    Ok((
        child
            .wait()?
            .code()
            .context("sandbox process interrupted")?,
        output,
        control,
    ))
}

pub(crate) fn run(repo: scl_repo::Repo, args: Args) -> Result<i32> {
    validate_image(&args.image)?;
    let identity = super::load_identity_full(args.identity)?;
    let signing = identity
        .signing
        .as_ref()
        .context("sandbox requires a v2 signing identity")?;
    let session = args.session.as_deref();
    if !args.secret.is_empty() {
        let ws = repo.ws_session(session)?.context("missing workspace")?;
        ensure!(
            ws.private_recipient.is_some() || repo.head_tip()? == Some(ws.base_snapshot),
            "refresh to the current public tip before granting secrets"
        );
    }
    let plan = repo.ws_run_plan_with_delivery(
        session,
        args.index,
        !args.secret.is_empty(),
        Some(&identity.enc),
        (!args.secret.is_empty()).then(|| (3, args.secret.clone())),
    )?;
    drop(repo);
    let (dir, grants) = plan.sandbox_input()?;
    let archive = archive(dir, false)?;
    // After this copy the container has no relationship to the live checkout.
    let grants = scl_crypto::Zeroizing::new(grants.to_vec());
    drop(plan);
    let receipt = execute(
        &archive,
        &grants,
        signing,
        &args.image,
        args.seconds,
        &args.cmd,
        &args.secret,
        None,
    )?;
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(receipt.execution.exit)
}

pub(crate) fn validate_image(image: &str) -> Result<()> {
    ensure!(
        cfg!(target_os = "linux"),
        "sandbox requires Linux with local Docker"
    );
    let (name, hash) = image
        .split_once("@sha256:")
        .context("pin the runtime image by digest")?;
    ensure!(
        !name.is_empty()
            && !name.starts_with('-')
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid runtime image digest"
    );
    Ok(())
}

pub(crate) fn archive(dir: &Path, snapshot: bool) -> Result<Vec<u8>> {
    let mut tar = Command::new("/usr/bin/tar");
    if snapshot {
        // The committed mode carries only executability. Ignore the caller's umask.
        tar.arg("--mode=u=rwX,go=rX");
    }
    let (status, archive, _) = bounded(
        tar.env_clear().current_dir(dir).args([
            "--format=ustar",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--sort=name",
            "--mtime=@0",
            "--exclude=.sc",
            "--exclude=.git",
            "-cf",
            "-",
            ".",
        ]),
        &[],
        64 << 20,
    )?;
    ensure!(status == 0, "could not archive workspace");
    Ok(archive)
}

pub(crate) fn execute(
    archive: &[u8],
    grants: &[u8],
    signing: &scl_crypto::signing::SigningKey,
    image: &str,
    seconds: u32,
    cmd: &[String],
    secret: &[String],
    batch: Option<(String, usize)>,
) -> Result<Receipt> {
    let config = docker()
        .args([
            "image",
            "inspect",
            "--format",
            "{{json .Config.Volumes}}",
            image,
        ])
        .output()?;
    ensure!(
        config.status.success() && matches!(config.stdout.as_slice(), b"null\n" | b"{}\n"),
        "runtime must be local and declare no volumes"
    );

    // PID 1 owns the deadline even if sc is killed. The agent runs as a
    // different uid so it cannot suspend the timer. No host paths are mounted.
    let started = docker()
        .args([
            "run",
            "--detach",
            "--label",
            &format!("sc.sandbox.pid={}", std::process::id()),
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--no-healthcheck",
            "--log-driver=none",
            "--memory=512m",
            "--memory-swap=512m",
            "--cpus=1",
            "--pids-limit=64",
            "--ulimit",
            "core=0",
            "--tmpfs",
            "/work:rw,nosuid,nodev,size=256m,mode=1777",
            "--workdir=/work",
            "--user=0:0",
            "--entrypoint=/bin/sleep",
            image,
            &seconds.to_string(),
        ])
        .output()?;
    ensure!(started.status.success(), "could not start isolated runtime");
    let container = Container(String::from_utf8(started.stdout)?.trim().to_owned());
    let exec = || {
        let mut c = docker();
        c.args(["exec", "-i", "--user=65534:65534", &container.0]);
        c
    };
    // Some daemons only warn when a requested resource controller is missing.
    let setup = r#"
        cd /sys/fs/cgroup
        read quota period <cpu.max
        test "$quota" = "$period"
        test "$(cat memory.max)" = 536870912
        test "$(cat memory.swap.max)" = 0
        test "$(cat pids.max)" = 64
        mkdir /work/checkout
        cd /work/checkout
        exec /bin/tar xf -
    "#;
    let (status, _, _) = bounded(exec().args(["/bin/sh", "-ec", setup]), archive, 4096)?;
    ensure!(status == 0, "sandbox cgroup check or checkout failed");
    // The guest shell confirms completion on a separate channel. Docker
    // errors and timeouts alone must never produce a signed command result.
    let (exit, output, control) = bounded(
        exec()
            .args([
                "/bin/sh",
                "-c",
                r#"cd /work/checkout || exit 1
                export SC_SECRETS_FD=3
                (exec "$@") 3<&0 </dev/null 2>&1
                code=$?
                printf "completed:%s" "$code" >&2
                exit "$code""#,
                "sc",
            ])
            .args(cmd),
        grants,
        1 << 20,
    )?;
    drop(container);
    // POSIX shells cannot distinguish these launch errors from explicit exits.
    ensure!(
        !matches!(exit, 126 | 127),
        "sandbox command could not be confirmed (reserved exit {exit})"
    );
    ensure!(
        control == format!("completed:{exit}").as_bytes(),
        "sandbox interrupted or Docker did not confirm completion"
    );
    let execution = Execution {
        image: image.to_owned(),
        archive: ObjectId::of(archive).to_hex(),
        command: cmd.to_vec(),
        grants: secret.to_vec(),
        seconds,
        batch,
        exit,
        output_hex: hex::encode(output),
    };
    let signature = hex::encode(sign_execution(signing, digest(&execution)?.as_bytes()));
    Ok(Receipt {
        execution,
        signer: signing.public().to_key_string(),
        signature,
    })
}
