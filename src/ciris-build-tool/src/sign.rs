//! `ciris-build-sign` — sign a `BuildManifest` for any CIRIS PoB primitive.
//!
//! Hybrid Ed25519 + ML-DSA-65, matching the verification side at
//! `ciris_verify_core::security::build_manifest::verify_build_manifest`.
//!
//! Usage in CI:
//!
//! ```text
//! ciris-build-sign \
//!     --primitive persist \
//!     --build-id "v0.1.0" \
//!     --target x86_64-unknown-linux-gnu \
//!     --binary target/release/persist-server \
//!     --binary-version 0.1.0 \
//!     --extras path/to/extras.json \
//!     --ed25519-seed steward.ed25519.seed \
//!     --mldsa-secret steward.mldsa65.secret \
//!     --key-id persist-steward-2026 \
//!     --output build-manifest.json
//! ```
//!
//! Or generate ephemeral keys for testing:
//!
//! ```text
//! ciris-build-sign generate-keys --output-dir ./test-keys/
//! ```

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use ciris_build_tool::{
    build_file_tree_extras, build_function_level_extras_from_file, file_tree_extras_to_value,
    function_level_extras_to_value, generate_ed25519_keypair, generate_mldsa65_keypair,
    parse_primitive, read_extra_hashes_file, read_key, self_test_crypto, sha256_file,
    sign_build_manifest,
};
use ciris_verify_core::security::build_manifest::ExemptRules;
use clap::{Parser, Subcommand};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(name = "ciris-build-sign")]
#[command(version = VERSION)]
#[command(about = "Sign a CIRIS PoB BuildManifest with hybrid Ed25519 + ML-DSA-65 signatures")]
struct Cli {
    #[arg(short, long)]
    verbose: bool,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Sign a build manifest. Reads/computes binary hash, optional
    /// extras JSON, and emits a signed JSON manifest.
    Sign {
        /// Primitive name. Use snake_case ("verify", "agent", "lens",
        /// "persist", "registry"). Anything else becomes Other(name).
        #[arg(long)]
        primitive: String,

        /// Build identifier (typically a git SHA or release tag).
        #[arg(long)]
        build_id: String,

        /// Target triple (e.g., x86_64-unknown-linux-gnu).
        #[arg(long)]
        target: String,

        /// Path to the binary whose SHA-256 the manifest covers.
        /// Mutually exclusive with --binary-hash, --tree, --manifest-from.
        #[arg(long, conflicts_with_all = ["binary_hash", "tree", "manifest_from"])]
        binary: Option<PathBuf>,

        /// Pre-computed binary hash ("sha256:..."). Mutually exclusive
        /// with --binary, --tree, --manifest-from.
        #[arg(long, conflicts_with_all = ["tree", "manifest_from"])]
        binary_hash: Option<String>,

        /// Binary version string from the primitive's source.
        #[arg(long)]
        binary_version: String,

        /// Path to extras JSON file (optional). Conflicts with --tree
        /// and --manifest-from since those produce typed extras.
        #[arg(long, conflicts_with_all = ["tree", "manifest_from"])]
        extras: Option<PathBuf>,

        /// File-tree mode: walk this directory, build a FileTreeExtras
        /// from per-file SHA-256 hashes, and use the canonical tree
        /// hash as the manifest's binary_hash.
        #[arg(long, conflicts_with = "manifest_from")]
        tree: Option<PathBuf>,

        /// Top-level paths under --tree to include (allowlist). Empty
        /// means walk the whole --tree root.
        #[arg(long, num_args = 0.., requires = "tree")]
        tree_include: Vec<String>,

        /// Directory basenames to skip anywhere in --tree.
        #[arg(long, num_args = 0.., requires = "tree")]
        tree_exempt_dir: Vec<String>,

        /// File extensions (without dot) to skip in --tree.
        #[arg(long, num_args = 0.., requires = "tree")]
        tree_exempt_ext: Vec<String>,

        /// JSON file containing additional path→sha256 entries to merge
        /// into the file-tree map (e.g., build-secret hashes).
        #[arg(long, requires = "tree")]
        tree_extra_hashes_file: Option<PathBuf>,

        /// Function-level mode: ingest a ciris-manifest-tool output
        /// JSON file (function table + metadata) and pack it into
        /// FunctionLevelExtras.
        #[arg(long)]
        manifest_from: Option<PathBuf>,

        /// Path to raw 32-byte Ed25519 seed file.
        #[arg(long)]
        ed25519_seed: PathBuf,

        /// Path to raw ML-DSA-65 secret seed file (32 bytes).
        #[arg(long)]
        mldsa_secret: PathBuf,

        /// Signing key identifier — the **pipeline node**'s federation key_id
        /// (formerly "steward"; under the FSD-003 pipeline-as-delegated-attester
        /// model this is the pipeline node, owner-bound to a human).
        #[arg(long)]
        key_id: String,

        /// Output path for the signed manifest. If omitted, writes to stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Generate a fresh Ed25519 + ML-DSA-65 keypair pair for testing
    /// or one-off CI bootstrap. Writes four files into --output-dir:
    ///   - ed25519.seed       (32 bytes, raw)
    ///   - ed25519.pub        (32 bytes, raw)
    ///   - mldsa65.secret     (32 bytes, raw)
    ///   - mldsa65.pub        (1952 bytes, raw)
    GenerateKeys {
        /// Directory to write keys into. Created if missing.
        #[arg(short, long)]
        output_dir: PathBuf,
    },

    /// Derive + print the PUBLIC keys of an EXISTING seed pair (never
    /// mutates, never emits secret material). Use this to surface the
    /// pipeline node's pubkeys for blessing — an accord holder delegates
    /// `infra:attest` to this key_id, and its pubkeys get pinned as the
    /// `pipeline_member`. Prints a JSON object (stdout) the client's
    /// "bless a CI keypair" card consumes, plus a human copy-block (stderr).
    Pubkey {
        /// Path to the existing raw 32-byte Ed25519 seed file.
        #[arg(long)]
        ed25519_seed: PathBuf,

        /// Path to the existing raw 32-byte ML-DSA-65 secret seed file.
        #[arg(long)]
        mldsa_secret: PathBuf,

        /// The pipeline node's federation `key_id` (e.g.
        /// `ciris-verify-build-pipeline`) these pubkeys belong to.
        #[arg(long)]
        key_id: String,
    },

    /// Run a quick crypto self-test (sign + verify on a fresh keypair).
    /// Exits 0 if the underlying primitives are working.
    SelfTest,

    /// Emit the `ciris-file-manifest/1` blob of a directory tree (CC
    /// 3.1.2.1, "The file-tree manifest"): one entry per file the build
    /// installs, by its relative path, size and SHA-256, sorted by path.
    /// Prints the blob's SHA-256 and length to stdout.
    FileManifest {
        /// The tree to walk (the files the build installs).
        #[arg(long)]
        tree: PathBuf,

        /// The project, e.g. `ciris-agent`.
        #[arg(long)]
        project: String,

        /// The version.
        #[arg(long)]
        version: String,

        /// The target, the family's `{target}` (e.g. `python-source-tree`).
        #[arg(long)]
        target: String,

        /// Top-level paths under --tree to include. Empty: the whole tree.
        #[arg(long, num_args = 0..)]
        tree_include: Vec<String>,

        /// Directory basenames to skip anywhere in --tree.
        #[arg(long, num_args = 0..)]
        tree_exempt_dir: Vec<String>,

        /// File extensions (without dot) to skip in --tree.
        #[arg(long, num_args = 0..)]
        tree_exempt_ext: Vec<String>,

        /// Where to write the blob.
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Sign a released installer and send it to one or more nodes
    /// (`agent_files:installer:{platform}`, CC 3.1.2.1 "An installer";
    /// CIRISVerify#412). Cuts the file into 512 KiB chunks, writes the
    /// one-file list and the chunk manifest, and signs one row over both. The
    /// first node drafts the row (or --head and --stands-on give its refs);
    /// every node gets the same row, then the file list and, once the row
    /// stands, the chunks it lacks. Say which earlier installer of the project
    /// and platform the row supersedes, or that there is none. An interrupted
    /// run continues with the --head, --stands-on and --asserted-at it prints.
    RegisterInstaller {
        /// The installer, as released. Listed by its own name.
        #[arg(long)]
        installer: PathBuf,

        /// A node's base URL; repeat for each. Falls back to `$REGISTRY_URL`.
        #[arg(long, num_args = 1..)]
        server: Vec<String>,

        /// The project the grant names, e.g. `ciris-agent`.
        #[arg(long)]
        project: String,

        /// The version.
        #[arg(long)]
        version: String,

        /// The platform, the family's `{platform}`, e.g. `macos-arm64`.
        #[arg(long)]
        platform: String,

        /// The row id of the manifest row of a build inside (64 hex digits);
        /// repeat for each.
        #[arg(long, num_args = 1.., required = true)]
        cites: Vec<String>,

        /// The row id of the earlier installer of this project and platform.
        #[arg(long, required_unless_present = "no_earlier")]
        supersedes: Option<String>,

        /// There is no earlier installer of this project and platform.
        #[arg(long, conflicts_with = "supersedes")]
        no_earlier: bool,

        /// The pipeline's Ed25519 seed (32 bytes, raw).
        #[arg(long)]
        ed25519_seed: PathBuf,

        /// The pipeline's ML-DSA-65 seed (32 bytes, raw).
        #[arg(long)]
        mldsa_secret: PathBuf,

        /// `refs.head`, with --stands-on: no draft is asked for.
        #[arg(long, requires = "stands_on")]
        head: Option<String>,

        /// `refs.also.stands_on`, with --head.
        #[arg(long, requires = "head")]
        stands_on: Option<String>,

        /// `asserted_at` in POSIX milliseconds, with --head. Default: now.
        #[arg(long, requires = "head")]
        asserted_at: Option<u64>,

        /// Sign and check, send nothing (needs --head and --stands-on).
        #[arg(long, requires = "head")]
        dry_run: bool,

        /// How long to wait for a draft, for the row to stand and for the
        /// joined file, in seconds.
        #[arg(long, default_value_t = 300)]
        wait_secs: u64,

        /// The pause between asks while waiting, in seconds.
        #[arg(long, default_value_t = 5)]
        poll_secs: u64,

        /// Send a bearer token over plain HTTP (a local node).
        #[arg(long)]
        allow_http: bool,
    },

    /// Sign a build as an edition-2 manifest row and register it with a
    /// server 0.7.0 node (CIRISVerify#384). Without --head and --stands-on
    /// the tool asks the node for the row's draft (POST /v1/builds/draft),
    /// takes refs.head, refs.also.stands_on and asserted_at from it, writes
    /// the row itself and signs it only if the draft is byte for byte that
    /// row. With --head and --stands-on it writes the row from those and
    /// asks for no draft. Either way it reads the statement and the blob
    /// back through Verify's own checks before anything leaves, then posts
    /// the statement (POST /v1/builds), puts the blob
    /// (PUT /v1/builds/{row}/manifest), and reads the row back
    /// (GET /v1/builds/{project}/{version}?target=) until it stands with
    /// its blob held, failing on a refusal or after --wait-secs. With
    /// --tree or --tree-manifest the row is a
    /// `provenance:file_manifest:{target}` row over a
    /// `ciris-file-manifest/1` blob; with --manifest it is a
    /// `provenance:build_manifest:{target}` row over that
    /// `ciris-binary-manifest/1` blob. With --dry-run nothing is sent.
    RegisterEdition2 {
        /// The server's base URL. Falls back to `$REGISTRY_URL`.
        #[arg(long)]
        server: Option<String>,

        /// The project the blob and the grant name.
        #[arg(long)]
        project: String,

        /// The version.
        #[arg(long)]
        version: String,

        /// The target, the family's `{target}`.
        #[arg(long)]
        target: String,

        /// A `ciris-binary-manifest/1` blob: registers a build-manifest row.
        #[arg(
            long,
            conflicts_with_all = ["tree", "tree_manifest"],
            required_unless_present_any = ["tree", "tree_manifest"]
        )]
        manifest: Option<PathBuf>,

        /// A directory tree: emits its `ciris-file-manifest/1` blob and
        /// registers a file-tree manifest row.
        #[arg(long, conflicts_with = "tree_manifest")]
        tree: Option<PathBuf>,

        /// A `ciris-file-manifest/1` blob already written (`file-manifest`):
        /// checked with Verify's codec, then registered as a file-tree
        /// manifest row.
        #[arg(long)]
        tree_manifest: Option<PathBuf>,

        /// Top-level paths under --tree to include. Empty: the whole tree.
        #[arg(long, num_args = 0.., requires = "tree")]
        tree_include: Vec<String>,

        /// Directory basenames to skip anywhere in --tree.
        #[arg(long, num_args = 0.., requires = "tree")]
        tree_exempt_dir: Vec<String>,

        /// File extensions (without dot) to skip in --tree.
        #[arg(long, num_args = 0.., requires = "tree")]
        tree_exempt_ext: Vec<String>,

        /// Also write the tree blob here (with --tree).
        #[arg(long, requires = "tree")]
        tree_output: Option<PathBuf>,

        /// The pipeline's Ed25519 seed (32 bytes, raw).
        #[arg(long)]
        ed25519_seed: PathBuf,

        /// The pipeline's ML-DSA-65 seed (32 bytes, raw).
        #[arg(long)]
        mldsa_secret: PathBuf,

        /// `refs.head`: the row id of the bundle in force (64 hex digits).
        /// With --stands-on: no draft is asked for. Without: the node's
        /// draft supplies it.
        #[arg(long, requires = "stands_on")]
        head: Option<String>,

        /// `refs.also.stands_on`: the row id of the owner's acceptance of the
        /// pipeline's grant (64 hex digits). Given with --head.
        #[arg(long, requires = "head")]
        stands_on: Option<String>,

        /// `refs.also.cites`: the row id of a manifest row this build
        /// bundles (64 hex digits); repeat for each.
        #[arg(long, num_args = 0..)]
        cites: Vec<String>,

        /// `asserted_at` in POSIX milliseconds, with --head. Default: now.
        /// Without --head the draft's is used.
        #[arg(long, requires = "head")]
        asserted_at: Option<u64>,

        /// Write the signed statement here (the approval's beside it, with
        /// `.approval` appended).
        #[arg(long)]
        statement_output: Option<PathBuf>,

        /// Sign and check the statement, send nothing (needs --head and
        /// --stands-on).
        #[arg(long, requires = "head")]
        dry_run: bool,

        /// How long to wait for a draft or for the row to stand, in seconds.
        #[arg(long, default_value_t = 300)]
        wait_secs: u64,

        /// The pause between asks while waiting, in seconds.
        #[arg(long, default_value_t = 5)]
        poll_secs: u64,

        /// With --tree or --tree-manifest: after the tree row, sign and
        /// register the pipeline's approval (`agent_files:build:{target}`)
        /// over the same blob, citing the tree row (CC 3.1.2.1, the
        /// pipeline's approval). The grant's scope must reach
        /// `agent_files:build`.
        #[arg(long)]
        approve: bool,

        /// Send the bearer token ($REGISTRY_ADMIN_TOKEN) to a server that is
        /// not https.
        #[arg(long)]
        allow_http: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let level = if cli.verbose {
        tracing::Level::DEBUG
    } else {
        tracing::Level::INFO
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    match cli.command {
        Cmd::Sign {
            primitive,
            build_id,
            target,
            binary,
            binary_hash,
            binary_version,
            extras,
            tree,
            tree_include,
            tree_exempt_dir,
            tree_exempt_ext,
            tree_extra_hashes_file,
            manifest_from,
            ed25519_seed,
            mldsa_secret,
            key_id,
            output,
        } => {
            let primitive = parse_primitive(&primitive);

            // Resolve binary_hash + extras based on which input mode the
            // caller picked. Clap's conflicts_with_all enforces that at
            // most one is set.
            let (binary_hash, extras_json) = if let Some(tree_root) = tree {
                let rules = ExemptRules {
                    include_roots: tree_include,
                    exempt_dirs: tree_exempt_dir,
                    exempt_extensions: tree_exempt_ext,
                };
                let extra_hashes = match tree_extra_hashes_file {
                    Some(p) => Some(read_extra_hashes_file(&p)?),
                    None => None,
                };
                let extras = build_file_tree_extras(&tree_root, rules, extra_hashes)?;
                eprintln!(
                    "File-tree mode: walked {}, hashed {} files, tree_hash = {}",
                    tree_root.display(),
                    extras.file_count,
                    extras.file_tree_hash
                );
                (
                    extras.file_tree_hash.clone(),
                    Some(file_tree_extras_to_value(&extras)?),
                )
            } else if let Some(manifest_path) = manifest_from {
                let (extras, source) = build_function_level_extras_from_file(&manifest_path)?;
                eprintln!(
                    "Function-level mode: ingested {} (functions={}, source binary_hash={})",
                    manifest_path.display(),
                    extras.functions.len(),
                    source.binary_hash
                );
                // Use the source manifest's binary_hash so federation
                // peers can match by binary even without parsing extras.
                (
                    source.binary_hash.clone(),
                    Some(function_level_extras_to_value(&extras)?),
                )
            } else {
                // Binary-blob mode (existing behavior).
                let bh = match (binary, binary_hash) {
                    (Some(p), None) => {
                        refuse_mismatched_wheel(&p, &binary_version, &target)?;
                        sha256_file(&p)?
                    },
                    (None, Some(h)) => h,
                    (None, None) => {
                        anyhow::bail!(
                            "must specify exactly one of: --binary, --binary-hash, --tree, --manifest-from"
                        )
                    },
                    (Some(_), Some(_)) => unreachable!("clap conflicts_with_all"),
                };
                let ex = match extras {
                    Some(p) => {
                        let s = fs::read_to_string(&p)
                            .with_context(|| format!("read extras at {}", p.display()))?;
                        Some(serde_json::from_str(&s).context("parse extras JSON")?)
                    },
                    None => None,
                };
                (bh, ex)
            };

            let ed_seed = read_key(&ed25519_seed)?;
            let mldsa_seed = read_key(&mldsa_secret)?;

            let signed = sign_build_manifest(
                primitive,
                build_id,
                target,
                binary_hash,
                binary_version,
                extras_json,
                &ed_seed,
                &mldsa_seed,
                &key_id,
            )?;

            match output {
                Some(p) => {
                    fs::write(&p, &signed)
                        .with_context(|| format!("write manifest to {}", p.display()))?;
                    eprintln!("Signed manifest written to {}", p.display());
                },
                None => {
                    use std::io::Write;
                    std::io::stdout().write_all(&signed)?;
                },
            }
        },

        Cmd::GenerateKeys { output_dir } => {
            fs::create_dir_all(&output_dir)
                .with_context(|| format!("create output dir {}", output_dir.display()))?;

            let (ed_seed, ed_pub) = generate_ed25519_keypair()?;
            let (mldsa_secret, mldsa_pub) = generate_mldsa65_keypair()?;

            let ed_seed_path = output_dir.join("ed25519.seed");
            let ed_pub_path = output_dir.join("ed25519.pub");
            let mldsa_secret_path = output_dir.join("mldsa65.secret");
            let mldsa_pub_path = output_dir.join("mldsa65.pub");

            // The two secret files are created owner-only and never over an
            // existing file: a key already there is not replaced.
            write_new_secret(&ed_seed_path, &*ed_seed)?;
            write_new_secret(&mldsa_secret_path, &*mldsa_secret)?;
            fs::write(&ed_pub_path, ed_pub)?;
            fs::write(&mldsa_pub_path, &mldsa_pub)?;

            eprintln!("Generated keypair in {}", output_dir.display());
            eprintln!("  ed25519.seed   ({}B, mode 0600)", 32);
            eprintln!("  ed25519.pub    ({}B)", 32);
            eprintln!("  mldsa65.secret ({}B, mode 0600)", mldsa_secret.len());
            eprintln!("  mldsa65.pub    ({}B)", mldsa_pub.len());
        },

        Cmd::Pubkey {
            ed25519_seed,
            mldsa_secret,
            key_id,
        } => {
            use base64::{engine::general_purpose::STANDARD, Engine};
            use ciris_crypto::{ClassicalSigner, Ed25519Signer, MlDsa65Signer, PqcSigner};
            use sha2::{Digest, Sha256};

            // Derive the PUBLIC halves from the existing seeds. Never writes,
            // never prints a seed byte.
            let ed_seed = read_key(&ed25519_seed)?;
            let mldsa_seed = read_key(&mldsa_secret)?;
            let ed_pub = Ed25519Signer::from_seed(&ed_seed)
                .map_err(|e| anyhow::anyhow!("Ed25519 seed: {e}"))?
                .public_key()
                .map_err(|e| anyhow::anyhow!("Ed25519 pubkey: {e}"))?;
            let mldsa_pub = MlDsa65Signer::from_seed(&mldsa_seed)
                .map_err(|e| anyhow::anyhow!("ML-DSA-65 seed: {e}"))?
                .public_key()
                .map_err(|e| anyhow::anyhow!("ML-DSA-65 pubkey: {e}"))?;

            let ed_b64 = STANDARD.encode(&ed_pub);
            let mldsa_b64 = STANDARD.encode(&mldsa_pub);
            // Short fingerprint over both pubkeys — for a human to eyeball
            // that the blessed key matches the key CI actually signs with.
            let mut h = Sha256::new();
            h.update(&ed_pub);
            h.update(&mldsa_pub);
            let fingerprint = hex::encode(&h.finalize()[..16]);

            // JSON (stdout) — the shape the client's "bless a CI keypair"
            // card + the pipeline_member registration consume.
            let out = serde_json::json!({
                "key_id": key_id,
                "identity_type": "node",
                "delegation_scope": "infra:attest",
                "ed25519_pubkey_b64": ed_b64,
                "ml_dsa_65_pubkey_b64": mldsa_b64,
                "algorithms": { "classical": "Ed25519", "pqc": "ML-DSA-65" },
                "fingerprint_sha256": fingerprint,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);

            // Human copy-block (stderr) — matches the FederationIdCard format.
            eprintln!("\n── bless this CI keypair ──");
            eprintln!("key_id: {key_id}");
            eprintln!("signing_ed25519: {ed_b64}");
            eprintln!("signing_ml_dsa_65: {mldsa_b64}");
            eprintln!("fingerprint: {fingerprint}");
            eprintln!("scope: infra:attest");
        },

        Cmd::SelfTest => {
            self_test_crypto()?;
            println!("ciris-build-sign self-test: OK");
        },

        Cmd::FileManifest {
            tree,
            project,
            version,
            target,
            tree_include,
            tree_exempt_dir,
            tree_exempt_ext,
            output,
        } => {
            let rules = ExemptRules {
                include_roots: tree_include,
                exempt_dirs: tree_exempt_dir,
                exempt_extensions: tree_exempt_ext,
            };
            let (m, bytes) = ciris_build_tool::edition2::emit_file_manifest(
                &tree, &rules, &project, &version, &target,
            )?;
            if let Some(w) = ciris_build_tool::edition2::blob_bound(bytes.len())? {
                eprintln!("{w}");
            }
            fs::write(&output, &bytes).with_context(|| format!("write {}", output.display()))?;
            eprintln!(
                "File manifest: {} files under {}, written to {}",
                m.files.len(),
                tree.display(),
                output.display()
            );
            use sha2::{Digest, Sha256};
            println!(
                "{{\"manifest_hash\":\"{}\",\"manifest_size\":{}}}",
                hex::encode(Sha256::digest(&bytes)),
                bytes.len()
            );
        },

        Cmd::RegisterInstaller {
            installer,
            server,
            project,
            version,
            platform,
            cites,
            supersedes,
            no_earlier: _,
            ed25519_seed,
            mldsa_secret,
            head,
            stands_on,
            asserted_at,
            dry_run,
            wait_secs,
            poll_secs,
            allow_http,
        } => {
            use ciris_build_tool::edition2::installer::{
                cut, draft_body, mint, send, sign_draft, InstallerSubject, Pace, RowRefs,
            };
            use ciris_build_tool::edition2::routes::{
                clean, fetch_draft_of, now_ms, HttpTransport, Wait,
            };
            use ciris_build_tool::edition2::{
                load_key, parse_row_id, pipeline_of, DEFAULT_MAX_SKEW_MS,
            };

            let servers = match (dry_run, server.is_empty()) {
                (true, _) => Vec::new(),
                (false, false) => server,
                (false, true) => vec![std::env::var("REGISTRY_URL").map_err(|_| {
                    anyhow::anyhow!("pass --server, set REGISTRY_URL, or pass --dry-run")
                })?],
            };
            let nodes = servers
                .iter()
                .map(|s| {
                    let token = std::env::var("REGISTRY_ADMIN_TOKEN").ok();
                    Ok((clean(s), HttpTransport::new(s, token, allow_http)?))
                })
                .collect::<Result<Vec<_>>>()?;
            let cites = cites
                .iter()
                .map(|c| parse_row_id(c))
                .collect::<Result<Vec<_>>>()?;
            let supersedes = supersedes.as_deref().map(parse_row_id).transpose()?;
            let key = load_key(&mldsa_secret, &ed25519_seed)?;
            let installer = cut(&installer, &project, &version, &platform)?;
            eprintln!(
                "{}: {} bytes, sha256 {}, {} chunks",
                installer.file().path,
                installer.file().size,
                hex::encode(installer.file().sha256),
                installer.chunks.chunks().len()
            );
            let subject = InstallerSubject {
                installer: &installer,
                cites: &cites,
                supersedes,
            };
            let pace = Pace {
                wait: Wait {
                    deadline: std::time::Duration::from_secs(wait_secs),
                    interval: std::time::Duration::from_secs(poll_secs),
                },
                ..Pace::default()
            };
            let (statement, row_id, refs) = match (&head, &stands_on, nodes.first()) {
                (Some(h), Some(s), _) => {
                    let refs = RowRefs {
                        head: parse_row_id(h)?,
                        stands_on: parse_row_id(s)?,
                        asserted_at: match asserted_at {
                            Some(t) => t,
                            None => now_ms()?,
                        },
                    };
                    let (statement, row_id) = mint(&key, &subject, &refs)?;
                    (statement, row_id, refs)
                },
                (_, _, Some((_, first))) => {
                    let body = draft_body(&subject, &pipeline_of(&key));
                    let draft = fetch_draft_of(first, &body, pace.wait)?;
                    let signed =
                        sign_draft(&key, &subject, &draft, now_ms()?, DEFAULT_MAX_SKEW_MS)?;
                    let refs = RowRefs {
                        head: signed.refs.head,
                        stands_on: signed.refs.stands_on,
                        asserted_at: signed.refs.asserted_at,
                    };
                    (signed.statement, signed.row_id, refs)
                },
                _ => anyhow::bail!("--dry-run needs --head and --stands-on"),
            };
            eprintln!(
                "Signed and checked: installer row {} ({project} {version} {platform})",
                hex::encode(row_id)
            );
            eprintln!(
                "To continue this row later: --head {} --stands-on {} --asserted-at {}",
                hex::encode(refs.head),
                hex::encode(refs.stands_on),
                refs.asserted_at
            );
            // Each node by itself: one that fails keeps none of the others from
            // the installer, and the run still fails.
            let mut failed = Vec::new();
            for (name, node) in &nodes {
                eprintln!("== {name}");
                match send(node, &installer, &statement, &row_id, pace) {
                    Ok(s) => eprintln!(
                        "OK: {name} holds the installer ({} chunks sent, {} held before)",
                        s.sent, s.held
                    ),
                    Err(e) => {
                        eprintln!("FAILED: {name}: {e:#}");
                        failed.push(name.as_str());
                    },
                }
            }
            if !failed.is_empty() {
                anyhow::bail!(
                    "{} of {} nodes did not take the installer: {}",
                    failed.len(),
                    nodes.len(),
                    failed.join(", ")
                );
            }
        },

        Cmd::RegisterEdition2 {
            server,
            project,
            version,
            target,
            manifest,
            tree,
            tree_manifest,
            tree_include,
            tree_exempt_dir,
            tree_exempt_ext,
            tree_output,
            ed25519_seed,
            mldsa_secret,
            head,
            stands_on,
            cites,
            asserted_at,
            statement_output,
            dry_run,
            wait_secs,
            poll_secs,
            approve,
            allow_http,
        } => {
            use ciris_build_tool::edition2::routes::{
                now_ms, read_back, register_drafted, register_statement, HttpTransport, Wait,
            };
            use ciris_build_tool::edition2::{
                blob_bound, check_tree_blob, emit_file_manifest, load_key, mint_statement,
                parse_row_id, BuildSubject, DEFAULT_MAX_SKEW_MS,
            };
            use ciris_verify_core::edition2::build_standing::ManifestKind;

            let server = if dry_run {
                None
            } else {
                match server.or_else(|| std::env::var("REGISTRY_URL").ok()) {
                    Some(s) => Some(s),
                    None => anyhow::bail!("pass --server, set REGISTRY_URL, or pass --dry-run"),
                }
            };
            let (kind, blob) = match (tree, tree_manifest, manifest) {
                (Some(root), _, _) => {
                    let rules = ExemptRules {
                        include_roots: tree_include,
                        exempt_dirs: tree_exempt_dir,
                        exempt_extensions: tree_exempt_ext,
                    };
                    let (_, bytes) =
                        emit_file_manifest(&root, &rules, &project, &version, &target)?;
                    if let Some(out) = &tree_output {
                        fs::write(out, &bytes)
                            .with_context(|| format!("write {}", out.display()))?;
                    }
                    (ManifestKind::FileTree, bytes)
                },
                (None, Some(path), _) => {
                    let bytes =
                        fs::read(&path).with_context(|| format!("read {}", path.display()))?;
                    check_tree_blob(&bytes, &project, &version, &target)
                        .with_context(|| format!("{}", path.display()))?;
                    (ManifestKind::FileTree, bytes)
                },
                (None, None, Some(path)) => {
                    let bytes =
                        fs::read(&path).with_context(|| format!("read {}", path.display()))?;
                    ciris_build_tool::edition2::check_binary_blob(
                        &bytes, &project, &version, &target,
                    )
                    .with_context(|| format!("{}", path.display()))?;
                    (ManifestKind::Build, bytes)
                },
                (None, None, None) => anyhow::bail!("pass --tree, --tree-manifest or --manifest"),
            };
            if approve && kind != ManifestKind::FileTree {
                anyhow::bail!("--approve needs --tree or --tree-manifest");
            }
            if let Some(w) = blob_bound(blob.len())? {
                eprintln!("{w}");
            }
            let cites = cites
                .iter()
                .map(|c| parse_row_id(c))
                .collect::<Result<Vec<_>>>()?;
            let key = load_key(&mldsa_secret, &ed25519_seed)?;
            let wait = Wait {
                deadline: std::time::Duration::from_secs(wait_secs),
                interval: std::time::Duration::from_secs(poll_secs),
            };
            // --head and --stands-on (clap requires both or neither): the row
            // is written from them and no draft is asked for.
            let given = match (&head, &stands_on) {
                (Some(h), Some(s)) => Some((
                    parse_row_id(h)?,
                    parse_row_id(s)?,
                    match asserted_at {
                        Some(t) => t,
                        None => now_ms()?,
                    },
                )),
                _ => None,
            };
            let transport = match &server {
                Some(s) => Some(HttpTransport::new(
                    s,
                    std::env::var("REGISTRY_ADMIN_TOKEN").ok(),
                    allow_http,
                )?),
                None => None,
            };
            let write_statement = |statement: &[u8], suffix: &str| -> Result<()> {
                if let Some(out) = &statement_output {
                    let mut p = out.clone().into_os_string();
                    p.push(suffix);
                    fs::write(&p, statement)
                        .with_context(|| format!("write {}", p.to_string_lossy()))?;
                }
                Ok(())
            };
            // One row: written from the given refs or from the node's draft,
            // then registered (when a server is named). Returns its row id.
            let one = |subject: BuildSubject<'_>, suffix: &str, what: &str| -> Result<[u8; 32]> {
                let row_id = match (given, &transport) {
                    (Some((h, s, at)), t) => {
                        let (statement, row_id) =
                            mint_statement(&key, &subject.with_refs(h, s, at))?;
                        eprintln!(
                            "Signed and checked: {} row {} ({project} {version} {target})",
                            subject.kind.family(),
                            hex::encode(row_id)
                        );
                        write_statement(&statement, suffix)?;
                        if let Some(t) = t {
                            register_statement(
                                t,
                                &statement,
                                &row_id,
                                subject.blob,
                                &read_back(subject.project, subject.version, subject.target),
                                wait,
                            )
                            .with_context(|| format!("register-edition2 {what}"))?;
                        }
                        row_id
                    },
                    (None, Some(t)) => {
                        let (signed, _) = register_drafted(
                            t,
                            &key,
                            &subject,
                            now_ms()?,
                            DEFAULT_MAX_SKEW_MS,
                            wait,
                        )
                        .with_context(|| format!("register-edition2 {what}"))?;
                        write_statement(&signed.statement, suffix)?;
                        signed.row_id
                    },
                    (None, None) => anyhow::bail!("--dry-run needs --head and --stands-on"),
                };
                if transport.is_some() {
                    eprintln!(
                        "OK: {what} {project} {version} {target} stands (row {}), blob held",
                        hex::encode(row_id)
                    );
                }
                Ok(row_id)
            };
            let subject = BuildSubject {
                kind,
                project: &project,
                version: &version,
                target: &target,
                blob: &blob,
                cites: &cites,
            };
            let row_id = one(subject, "", "row")?;
            if approve {
                // The approval cites the tree row just registered.
                let tree_row = [row_id];
                one(
                    BuildSubject {
                        kind: ManifestKind::Approval,
                        cites: &tree_row,
                        ..subject
                    },
                    ".approval",
                    "approval",
                )?;
            }
        },
    }

    Ok(())
}

/// CIRISVerify#306 (CIRISPersist#1029): before signing a **wheel**, confirm it
/// is the version and platform the manifest is about to claim. Persist's CI
/// signed v53.1.8 manifests over a v29 wheel picked by `ls … | head -1` from a
/// cache-restored directory; every signature was genuine, so the v29 wheel
/// would then have verified as v53.1.8. This refuses at the only moment the
/// mistake is cheap, through the same check the verifier runs
/// (`verify_wheel_blob`), so the two ends cannot disagree. Non-wheel binaries
/// carry no embedded version and are signed as before.
fn refuse_mismatched_wheel(
    path: &std::path::Path,
    binary_version: &str,
    target: &str,
) -> anyhow::Result<()> {
    if path.extension().and_then(|e| e.to_str()) != Some("whl") {
        return Ok(());
    }
    let bytes = fs::read(path).with_context(|| format!("read wheel {}", path.display()))?;
    let identity = ciris_verify_core::security::wheel::read_wheel_identity(&bytes)
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    ciris_verify_core::security::wheel::check_wheel_matches(&identity, binary_version, target)
        .map_err(|e| {
            anyhow::anyhow!(
                "refusing to sign {}: {e}. Is this the wheel you built for this release, \
                 or one left behind in a cached directory?",
                path.display()
            )
        })?;
    eprintln!(
        "Wheel identity confirmed: {} {} ({})",
        identity.name,
        identity.version,
        identity.platforms().join(", ")
    );
    Ok(())
}

/// Write a secret to a file that must not exist yet, readable by its owner
/// alone from the first byte on Unix.
fn write_new_secret(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(|| {
        format!(
            "create {} (a key file already there is not replaced)",
            path.display()
        )
    })?;
    file.write_all(bytes)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::write_new_secret;

    #[test]
    fn a_secret_file_is_private_and_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ed25519.seed");
        write_new_secret(&path, &[7u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(write_new_secret(&path, &[9u8; 32]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), vec![7u8; 32]);
    }
}
