//! Disposable jobs. The guest never mounts a host path or writes back into a checkout.
use anyhow::{ensure, Context, Result};
use scl_core::ObjectId;
use scl_crypto::signing::{sign_execution, verify_execution};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_RECEIPT_BYTES: usize = 4 << 20;
const MAX_RECEIPT_LIST_ITEMS: usize = 4096;
const MAX_RECEIPT_ITEM_BYTES: usize = 128 << 10;
const MAX_IMAGE_BYTES: usize = 1024;
const MAX_SANDBOX_OUTPUT_BYTES: usize = 1 << 20;
const MAX_OUTPUT_HEX_BYTES: usize = MAX_SANDBOX_OUTPUT_BYTES * 2;
const MAX_KEY_STRING_BYTES: usize = 128;
const SIGNATURE_HEX_BYTES: usize = 128;
/// Largest input one job can receive.
pub(crate) const MAX_ARCHIVE_BYTES: u64 = 64 << 20;
/// Raise this whenever a container flag, script or [`Profile`] limit in [`execute`] changes,
/// so that results from the earlier sandbox are not reused.
const SANDBOX_REVISION: u32 = 1;

/// Fixed container sizes. The signed receipt names one, so a reviewer knows what the job ran under.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Profile {
    /// 1 CPU, 512 MiB memory, 256 MiB workspace, 64 tasks.
    #[default]
    Standard,
    /// 4 CPUs, 16 GiB memory, 12 GiB workspace, 4096 tasks. Runs programs built in the workspace.
    Large,
}

/// Resource ceilings behind a [`Profile`]. The workspace is memory-backed and counts against memory.
struct Limits {
    cpus: u32,
    memory_mib: u64,
    work_mib: u64,
    tasks: u32,
    /// Tmpfs option for programs in the workspace. Docker's own default is `noexec`.
    work_exec: &'static str,
}

impl Profile {
    fn limits(self) -> Limits {
        let (cpus, memory_mib, work_mib, tasks, work_exec) = match self {
            Self::Standard => (1, 512, 256, 64, "noexec"),
            // Hosted CI runners have four CPUs and Docker refuses to promise more than the host has.
            Self::Large => (4, 16 << 10, 12 << 10, 4096, "exec"),
        };
        Limits {
            cpus,
            memory_mib,
            work_mib,
            tasks,
            work_exec,
        }
    }

    fn is_standard(&self) -> bool {
        *self == Self::Standard
    }
}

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
    /// Container size. The host must have the CPUs and memory it names.
    #[arg(long, value_enum, default_value_t)]
    profile: Profile,
    /// Grant a named secret on descriptor 3. Repeat for more.
    #[arg(long)]
    secret: Vec<String>,
    /// V2 identity used to sign the receipt and authorize grants.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Directory of earlier receipts, outside the repository. Reuse a passing one signed
    /// by this identity for exactly the same job, otherwise run it and keep the receipt.
    #[arg(long, conflicts_with = "secret")]
    proofs: Option<PathBuf>,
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
    /// Omitted for the standard size so earlier receipts keep their signed encoding.
    #[serde(default, skip_serializing_if = "Profile::is_standard")]
    profile: Profile,
    /// [`SANDBOX_REVISION`] of a result kept for reuse. Other receipts omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<u32>,
    pub exit: i32,
    pub output_hex: String,
}

/// A receipt whose signature was made here or checked against a trusted key. It cannot be
/// parsed directly, so code that holds one never acts on an unverified result.
#[derive(Serialize)]
pub(crate) struct Receipt {
    execution: Execution,
    signer: String,
    signature: String,
}

/// A receipt as read from a file or bundle. [`Unverified::verify`] is the only way to its content.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Unverified {
    execution: Execution,
    signer: String,
    signature: String,
}

fn digest(execution: &Execution) -> Result<ObjectId> {
    Ok(ObjectId::of(&serde_json::to_vec(execution)?))
}

/// Parse a receipt only after enforcing its encoded byte limit.
pub(crate) fn parse_receipt(bytes: &[u8]) -> Result<Unverified> {
    ensure!(
        bytes.len() <= MAX_RECEIPT_BYTES,
        "receipt exceeds the {MAX_RECEIPT_BYTES}-byte limit"
    );
    Ok(serde_json::from_slice(bytes)?)
}

/// Read a receipt without allowing a file to exceed the shared parser limit.
pub(crate) fn read_receipt(path: &Path) -> Result<Unverified> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_RECEIPT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    parse_receipt(&bytes)
}

struct ReceiptSizeWriter {
    remaining: usize,
    exceeded: bool,
}

impl Write for ReceiptSizeWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.remaining {
            self.exceeded = true;
            return Err(std::io::Error::other("receipt size limit exceeded"));
        }
        self.remaining -= bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn validate_serialized_size(receipt: &Receipt) -> Result<()> {
    let mut writer = ReceiptSizeWriter {
        remaining: MAX_RECEIPT_BYTES,
        exceeded: false,
    };
    let result = serde_json::to_writer(&mut writer, receipt);
    ensure!(
        !writer.exceeded,
        "serialized receipt exceeds the {MAX_RECEIPT_BYTES}-byte limit"
    );
    result?;
    Ok(())
}

pub(crate) fn verify(path: &Path, trusted: &str) -> Result<()> {
    let receipt = read_receipt(path)?.verify(trusted)?;
    println!("verified execution, exit {}", receipt.execution.exit);
    Ok(())
}

impl Unverified {
    /// Check the field limits, the signer and the signature.
    pub fn verify(self, trusted: &str) -> Result<Receipt> {
        let receipt = Receipt {
            execution: self.execution,
            signer: self.signer,
            signature: self.signature,
        };
        receipt.check(trusted)?;
        Ok(receipt)
    }
}

impl Receipt {
    pub fn execution(&self) -> &Execution {
        &self.execution
    }

    pub fn check(&self, trusted: &str) -> Result<()> {
        self.validate_fields()?;
        let key = scl_crypto::SigPublicKey::from_key_string(trusted)?;
        let mut signature = [0; 64];
        hex::decode_to_slice(&self.signature, &mut signature)?;
        ensure!(
            self.signer == trusted
                && verify_execution(&key, digest(&self.execution)?.as_bytes(), &signature),
            "untrusted execution record"
        );
        Ok(())
    }

    fn validate_fields(&self) -> Result<()> {
        self.execution.validate_fields()?;
        ensure!(
            self.signer.len() <= MAX_KEY_STRING_BYTES,
            "receipt signer exceeds the {MAX_KEY_STRING_BYTES}-byte limit"
        );
        ensure!(
            self.signature.len() == SIGNATURE_HEX_BYTES
                && self.signature.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid receipt signature"
        );
        Ok(())
    }
}

impl Execution {
    fn validate_fields(&self) -> Result<()> {
        ensure!(
            self.image.len() <= MAX_IMAGE_BYTES,
            "receipt image exceeds the {MAX_IMAGE_BYTES}-byte limit"
        );
        ensure!(
            self.archive.len() == 64 && self.archive.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid receipt archive digest"
        );
        ensure!(
            self.command.len() <= MAX_RECEIPT_LIST_ITEMS,
            "receipt command exceeds the {MAX_RECEIPT_LIST_ITEMS}-item limit"
        );
        ensure!(
            self.command
                .iter()
                .all(|part| part.len() <= MAX_RECEIPT_ITEM_BYTES),
            "receipt command item exceeds the {MAX_RECEIPT_ITEM_BYTES}-byte limit"
        );
        ensure!(
            self.grants.len() <= MAX_RECEIPT_LIST_ITEMS,
            "receipt grants exceed the {MAX_RECEIPT_LIST_ITEMS}-item limit"
        );
        ensure!(
            self.grants
                .iter()
                .all(|grant| grant.len() <= MAX_RECEIPT_ITEM_BYTES),
            "receipt grant exceeds the {MAX_RECEIPT_ITEM_BYTES}-byte limit"
        );
        if let Some((batch, _)) = &self.batch {
            ensure!(
                batch.len() <= MAX_RECEIPT_ITEM_BYTES,
                "receipt batch exceeds the {MAX_RECEIPT_ITEM_BYTES}-byte limit"
            );
        }
        ensure!(
            self.output_hex.len() <= MAX_OUTPUT_HEX_BYTES
                && self.output_hex.len().is_multiple_of(2)
                && self.output_hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid or oversized receipt output"
        );
        Ok(())
    }
}

fn signed_receipt(
    execution: Execution,
    signing: &scl_crypto::signing::SigningKey,
) -> Result<Receipt> {
    let signer = signing.public().to_key_string();
    let mut receipt = Receipt {
        execution,
        signer,
        signature: "0".repeat(SIGNATURE_HEX_BYTES),
    };
    receipt.validate_fields()?;
    validate_serialized_size(&receipt)?;
    receipt.signature = hex::encode(sign_execution(
        signing,
        digest(&receipt.execution)?.as_bytes(),
    ));
    Ok(receipt)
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
    // Resolve links once, so the directory checked here is the one written later.
    let proofs = match &args.proofs {
        Some(dir) => {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("cannot use --proofs {}", dir.display()))?;
            let dir = dir.canonicalize()?;
            ensure!(
                !dir.starts_with(repo.layout().root.canonicalize()?),
                "keep --proofs outside the repository, its receipts contain job output"
            );
            Some(dir)
        }
        None => None,
    };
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
    let proof = match &proofs {
        Some(dir) => {
            let job = Job {
                image: &args.image,
                archive: ObjectId::of(&archive).to_hex(),
                command: &args.cmd,
                seconds: args.seconds,
                profile: args.profile,
                revision: SANDBOX_REVISION,
            };
            let path = dir.join(job.file_name()?);
            if let Some(receipt) = job.find(&path, &signing.public().to_key_string()) {
                eprintln!("reused the signed result in {}", path.display());
                println!("{}", serde_json::to_string(&receipt)?);
                return Ok(receipt.execution.exit);
            }
            Some(path)
        }
        None => None,
    };
    let receipt = execute(
        &archive,
        &grants,
        signing,
        &args.image,
        args.seconds,
        args.profile,
        &args.cmd,
        &args.secret,
        None,
        proof.is_some(),
    )?;
    let json = serde_json::to_string(&receipt)?;
    println!("{json}");
    if let Some(path) = proof.filter(|_| receipt.execution.exit == 0) {
        // The result is already out. Losing the copy only costs a later rerun.
        if let Err(err) = scl_core::fsutil::atomic_write_durable_owner_only(&path, json.as_bytes())
        {
            eprintln!("warning: could not keep the result: {err}");
        }
    }
    Ok(receipt.execution.exit)
}

/// Everything that decides a sandboxed result. No file times, names or branch are involved.
#[derive(Serialize)]
struct Job<'a> {
    image: &'a str,
    archive: String,
    command: &'a [String],
    seconds: u32,
    profile: Profile,
    revision: u32,
}

impl Job<'_> {
    fn file_name(&self) -> Result<String> {
        Ok(ObjectId::of(&serde_json::to_vec(self)?).to_hex() + ".json")
    }

    /// Anyone may write the directory, so trust only a passing receipt that `signer`
    /// signed for this job. The name is just an index. Anything else means a rerun.
    fn find(&self, path: &Path, signer: &str) -> Option<Receipt> {
        // Opening a planted pipe would block before any deadline exists.
        if !path.symlink_metadata().ok()?.is_file() {
            return None;
        }
        let receipt = read_receipt(path).ok()?.verify(signer).ok()?;
        let e = &receipt.execution;
        (e.exit == 0
            && e.batch.is_none()
            && e.grants.is_empty()
            && e.image == self.image
            && e.archive == self.archive
            && e.command == self.command
            && e.seconds == self.seconds
            && e.profile == self.profile
            && e.revision == Some(self.revision))
        .then_some(receipt)
    }
}

/// What a check runs under, whatever files it gets. A branch rule pins this digest (ADR-0080), so
/// a new [`SANDBOX_REVISION`] needs a new pin.
#[cfg(unix)]
pub(crate) fn policy_digest(
    image: &str,
    command: &[String],
    seconds: u32,
    profile: Profile,
) -> Result<ObjectId> {
    let fields = (
        "sc-forge-policy-v1",
        image,
        command,
        seconds,
        profile,
        SANDBOX_REVISION,
    );
    Ok(ObjectId::of(&serde_json::to_vec(&fields)?))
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
        MAX_ARCHIVE_BYTES,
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
    profile: Profile,
    cmd: &[String],
    secret: &[String],
    batch: Option<(String, usize)>,
    reusable: bool,
) -> Result<Receipt> {
    let preflight = Receipt {
        execution: Execution {
            image: image.to_owned(),
            archive: ObjectId::of(archive).to_hex(),
            command: cmd.to_vec(),
            grants: secret.to_vec(),
            seconds,
            profile,
            revision: reusable.then_some(SANDBOX_REVISION),
            batch,
            exit: 0,
            output_hex: String::new(),
        },
        signer: signing.public().to_key_string(),
        signature: "0".repeat(SIGNATURE_HEX_BYTES),
    };
    preflight.validate_fields()?;
    validate_serialized_size(&preflight)?;
    let mut execution = preflight.execution;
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

    // PID 1 reaps orphans. Its root timer owns the deadline even if sc is
    // killed, and the agent's uid cannot signal either. PID 1 exits only once
    // no zombie is left, so the timer first kills whatever could make more.
    // No workspace or credential is mounted from the host.
    let limits = profile.limits();
    let started = docker()
        .args([
            "run",
            "--detach",
            "--init",
            "--label",
            &format!("sc.sandbox.pid={}", std::process::id()),
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            // For the root timer only. The agent's uid holds no capability.
            "--cap-add=KILL",
            "--security-opt=no-new-privileges",
            "--no-healthcheck",
            "--log-driver=none",
            &format!("--memory={}m", limits.memory_mib),
            &format!("--memory-swap={}m", limits.memory_mib),
            &format!("--cpus={}", limits.cpus),
            &format!("--pids-limit={}", limits.tasks),
            "--ulimit",
            "core=0",
            "--tmpfs",
            &format!(
                "/work:rw,nosuid,nodev,{},size={}m,mode=1777",
                limits.work_exec, limits.work_mib
            ),
            "--workdir=/work",
            "--user=0:0",
            "--entrypoint=/bin/sh",
            image,
            "-c",
            r#"/bin/sleep "$1"; kill -9 -1"#,
            "sc",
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
        test "$quota" = "$((period * $1))"
        test "$(cat memory.max)" = "$2"
        test "$(cat memory.swap.max)" = 0
        test "$(cat pids.max)" = "$3"
        mkdir /work/checkout
        cd /work/checkout
        exec /bin/tar xf -
    "#;
    let expected = [
        limits.cpus.to_string(),
        (limits.memory_mib << 20).to_string(),
        limits.tasks.to_string(),
    ];
    let (status, _, _) = bounded(
        exec().args(["/bin/sh", "-ec", setup, "sc"]).args(expected),
        archive,
        4096,
    )?;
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
        MAX_SANDBOX_OUTPUT_BYTES as u64,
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
    execution.exit = exit;
    execution.output_hex = hex::encode(output);
    signed_receipt(execution, signing)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestFile(PathBuf);

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn receipt() -> Receipt {
        Receipt {
            execution: Execution {
                batch: Some(("a".repeat(64), 1)),
                image: format!("example.invalid/runner@sha256:{}", "a".repeat(64)),
                archive: "b".repeat(64),
                command: vec!["sh".into(), "-c".into(), "printf ok".into()],
                grants: vec!["TOKEN".into()],
                seconds: 60,
                profile: Profile::Standard,
                revision: None,
                exit: 0,
                output_hex: hex::encode("ok"),
            },
            signer: format!("scl-sig-{}", "c".repeat(64)),
            signature: "d".repeat(SIGNATURE_HEX_BYTES),
        }
    }

    #[test]
    fn ordinary_receipt_fields_are_accepted() {
        let bytes = serde_json::to_vec(&receipt()).unwrap();
        parse_receipt(&bytes).unwrap();
    }

    #[test]
    fn profile_is_signed_and_the_standard_one_keeps_the_old_encoding() {
        let (_, identity) = scl_crypto::generate_identity_v2();
        let signing = identity.signing.as_ref().unwrap();
        let trusted = signing.public().to_key_string();
        let mut execution = receipt().execution;
        assert_eq!(
            serde_json::to_string(&execution).unwrap(),
            format!(
                r#"{{"batch":["{}",1],"image":"example.invalid/runner@sha256:{}","archive":"{}","command":["sh","-c","printf ok"],"grants":["TOKEN"],"seconds":60,"exit":0,"output_hex":"6f6b"}}"#,
                "a".repeat(64),
                "a".repeat(64),
                "b".repeat(64)
            )
        );
        execution.profile = Profile::Large;
        let mut receipt = signed_receipt(execution, signing).unwrap();
        let bytes = serde_json::to_string(&receipt).unwrap();
        assert!(bytes.contains(r#""profile":"large""#));
        parse_receipt(bytes.as_bytes())
            .unwrap()
            .verify(&trusted)
            .unwrap();
        assert!(parse_receipt(bytes.replace("large", "huge").as_bytes()).is_err());
        receipt.execution.profile = Profile::Standard;
        assert!(receipt.check(&trusted).is_err());
    }

    #[test]
    fn only_a_trusted_pass_of_the_same_job_is_reused() {
        let (_, identity) = scl_crypto::generate_identity_v2();
        let signing = identity.signing.as_ref().unwrap();
        let me = signing.public().to_key_string();
        let (_, other) = scl_crypto::generate_identity_v2();
        let stranger = other.signing.as_ref().unwrap();
        let file = TestFile(
            std::env::temp_dir().join(format!("scl-receipt-reuse-{}", std::process::id())),
        );
        let base = || {
            let mut e = receipt().execution;
            e.batch = None;
            e.grants.clear();
            e.revision = Some(SANDBOX_REVISION);
            e
        };
        let wanted = base();
        let job = Job {
            image: &wanted.image,
            archive: wanted.archive.clone(),
            command: &wanted.command,
            seconds: wanted.seconds,
            profile: wanted.profile,
            revision: SANDBOX_REVISION,
        };
        let found = |e: Execution, key| {
            let json = serde_json::to_vec(&signed_receipt(e, key).unwrap()).unwrap();
            std::fs::write(&file.0, json).unwrap();
            job.find(&file.0, &me).is_some()
        };
        assert!(job.find(&file.0, &me).is_none(), "nothing stored yet");
        assert!(found(base(), signing));
        assert!(!found(base(), stranger), "signed by someone else");
        let changes: [fn(&mut Execution); 10] = [
            |e| e.exit = 1,
            |e| e.batch = Some(("a".repeat(64), 1)),
            |e| e.grants.push("TOKEN".into()),
            |e| e.image = e.image.replace('a', "b"),
            |e| e.archive = "c".repeat(64),
            |e| e.command.push("--extra".into()),
            |e| e.seconds += 1,
            |e| e.profile = Profile::Large,
            |e| e.revision = None,
            |e| e.revision = Some(SANDBOX_REVISION + 1),
        ];
        for (i, change) in changes.into_iter().enumerate() {
            let mut e = base();
            change(&mut e);
            assert!(!found(e, signing), "change {i} must force a rerun");
        }
        let mut forged = signed_receipt(base(), signing).unwrap();
        forged.execution.output_hex = hex::encode("edited");
        std::fs::write(&file.0, serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(job.find(&file.0, &me).is_none(), "tampered");
    }

    #[test]
    fn receipt_bytes_are_bounded_before_parsing() {
        let bytes = vec![b' '; MAX_RECEIPT_BYTES + 1];
        let error = parse_receipt(&bytes).err().unwrap();
        assert!(error.to_string().contains("receipt exceeds"));
    }

    #[test]
    fn receipt_array_counts_are_bounded() {
        let mut receipt = receipt();
        receipt.execution.command = vec![String::new(); MAX_RECEIPT_LIST_ITEMS + 1];
        let error = receipt.validate_fields().err().unwrap();
        assert!(error.to_string().contains("command exceeds"));
    }

    #[test]
    fn receipt_string_lengths_are_bounded() {
        let mut receipt = receipt();
        receipt.execution.output_hex = "00".repeat((MAX_OUTPUT_HEX_BYTES / 2) + 1);
        let error = receipt.validate_fields().err().unwrap();
        assert!(error.to_string().contains("oversized receipt output"));
    }

    #[test]
    fn signed_receipt_round_trip_and_tamper() {
        let (_, identity) = scl_crypto::generate_identity_v2();
        let signing = identity.signing.as_ref().unwrap();
        let trusted = signing.public().to_key_string();
        let receipt = signed_receipt(receipt().execution, signing).unwrap();
        let bytes = serde_json::to_vec(&receipt).unwrap();
        parse_receipt(&bytes).unwrap().verify(&trusted).unwrap();
        let mut edited = parse_receipt(&bytes).unwrap();
        edited.execution.exit = 1;
        assert!(edited.verify(&trusted).is_err());
    }

    #[test]
    fn bounded_reader_accepts_exact_limit_only() {
        let (_, identity) = scl_crypto::generate_identity_v2();
        let signing = identity.signing.as_ref().unwrap();
        let trusted = signing.public().to_key_string();
        let receipt = signed_receipt(receipt().execution, signing).unwrap();
        let mut bytes = serde_json::to_vec(&receipt).unwrap();
        bytes.resize(MAX_RECEIPT_BYTES, b' ');
        let path = std::env::temp_dir().join(format!("scl-receipt-limit-{}", std::process::id()));
        let file = TestFile(path);
        std::fs::write(&file.0, &bytes).unwrap();
        read_receipt(&file.0).unwrap().verify(&trusted).unwrap();
        bytes.push(b' ');
        std::fs::write(&file.0, bytes).unwrap();
        let error = read_receipt(&file.0).err().unwrap();
        assert!(error.to_string().contains("receipt exceeds"));
    }

    #[test]
    fn private_entry_is_bounded_before_parsing() {
        let private_entry = " ".repeat(MAX_RECEIPT_BYTES + 1);
        let error = parse_receipt(private_entry.as_bytes()).err().unwrap();
        assert!(error.to_string().contains("receipt exceeds"));
    }

    #[test]
    fn producer_rejects_oversized_fields_and_serialization() {
        let (_, identity) = scl_crypto::generate_identity_v2();
        let signing = identity.signing.as_ref().unwrap();
        let mut oversized_field = receipt().execution;
        oversized_field.command = vec!["x".repeat(MAX_RECEIPT_ITEM_BYTES + 1)];
        assert!(oversized_field.validate_fields().is_err());

        let mut escaped_total = receipt().execution;
        let escaped_items = MAX_RECEIPT_BYTES / (MAX_RECEIPT_ITEM_BYTES * 2) + 1;
        escaped_total.command = vec!["\"".repeat(MAX_RECEIPT_ITEM_BYTES); escaped_items];
        let error = signed_receipt(escaped_total, signing).err().unwrap();
        assert!(error.to_string().contains("serialized receipt exceeds"));
    }

    #[test]
    fn maximum_output_round_trips() {
        let (_, identity) = scl_crypto::generate_identity_v2();
        let signing = identity.signing.as_ref().unwrap();
        let trusted = signing.public().to_key_string();
        let mut execution = receipt().execution;
        execution.output_hex = hex::encode(vec![b'x'; MAX_SANDBOX_OUTPUT_BYTES]);
        let receipt = signed_receipt(execution, signing).unwrap();
        let bytes = serde_json::to_vec(&receipt).unwrap();
        assert!(bytes.len() <= MAX_RECEIPT_BYTES);
        parse_receipt(&bytes).unwrap().verify(&trusted).unwrap();
    }
}
