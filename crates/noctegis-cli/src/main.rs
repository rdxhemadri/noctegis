use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use clap::{Parser, Subcommand};
use noctegis_core::audit::{AuditEvent, append_event, now_unix_secs, read_tail, verify_audit};
use noctegis_core::decoy::{DecoyBroker, DecoyKind, serve_decoy_broker};
use noctegis_core::egress::EgressEngine;
use noctegis_core::error::{Error, Result};
use noctegis_core::home::NoctegisHome;
use noctegis_core::proxy::ProxyServer;
use noctegis_core::sandbox::{SandboxSpec, run_sandboxed};

const EXIT_EGRESS_DENIED: u8 = 3;

#[derive(Parser)]
#[command(
    name = "noctegis",
    version,
    about = "Noctegis — Sovereign Zero-Trust & Anti-Surveillance Security Mesh (Phase 1 MVP)",
    disable_help_subcommand = true
)]
struct Cli {
    /// Noctegis home directory (default: $NOCTEGIS_HOME, then $XDG_CONFIG_HOME/noctegis, then ~/.config/noctegis)
    #[arg(long, global = true, env = "NOCTEGIS_HOME", value_name = "DIR")]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: CliCommand,
}

#[derive(Subcommand)]
enum CliCommand {
    /// Initialize policy.json and master.key in the Noctegis home
    Init {
        /// Overwrite existing policy and rotate the master key (invalidates existing decoys and the existing audit hash chain)
        #[arg(long)]
        force: bool,
    },

    /// Egress firewall: local HTTP/CONNECT proxy and policy checks
    Firewall {
        #[command(subcommand)]
        command: FirewallCommand,
    },

    /// Per-app decoy machine identities (HMAC-derived, rotating)
    Decoy {
        #[command(subcommand)]
        command: DecoyCommand,
    },

    /// Sandboxed runner for local AI agents and tools
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },

    /// Inspect the local audit log
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },

    /// Check prerequisites and run a sandbox self-test
    Doctor,
}

#[derive(Subcommand)]
enum FirewallCommand {
    /// Run the local HTTP/CONNECT proxy in the foreground
    Serve {
        /// Listen address override, e.g. 127.0.0.1:8787
        #[arg(long, value_name = "ADDR")]
        listen: Option<String>,

        /// Allow binding to a non-loopback address (dangerous: unauthenticated open proxy)
        #[arg(long)]
        allow_non_loopback: bool,
    },

    /// Evaluate egress policy for one or more hostnames (exit 3 if any is denied)
    Check {
        #[arg(required = true, value_name = "HOST")]
        hosts: Vec<String>,
    },
}

#[derive(Subcommand)]
enum DecoyCommand {
    /// Print the complete decoy identity bundle for an application as JSON
    Bundle {
        #[arg(long, value_name = "APP")]
        app: String,
    },

    /// Print one decoy identifier for an application
    Get {
        #[arg(long, value_name = "APP")]
        app: String,

        /// One of: mac, smbios-uuid, disk-serial, gpu-serial, canvas-seed
        #[arg(long, value_name = "KIND")]
        kind: String,
    },

    /// Serve decoy requests on <home>/decoy.sock in the foreground (JSON lines)
    Serve {
        /// Override the Unix socket path
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Run a command inside the sandbox; place the command after `--`
    Run {
        /// Workspace directory, the only read-write path the agent can see
        /// (default: <home>/workspace)
        #[arg(long, value_name = "DIR")]
        workdir: Option<PathBuf>,

        /// Wall-clock timeout in seconds (overrides agent.timeout_secs from policy)
        #[arg(long, value_name = "SECS")]
        timeout: Option<u64>,

        /// Grant an additional read-only path (repeatable; must be absolute)
        #[arg(long = "allow-read", value_name = "PATH")]
        allow_read: Vec<PathBuf>,

        /// Command and arguments, e.g. -- /bin/sh -c 'echo hi > out.txt'
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Print the most recent audit events as JSON lines
    Tail {
        #[arg(long, default_value_t = 20, value_name = "N")]
        limit: usize,
    },

    /// Verify the audit hash chain and HMACs (exits non-zero on failure)
    Verify {
        /// First chain sequence number expected (1 for a full log; use the first
        /// sequence of a later segment when verifying a rotated/archived file)
        #[arg(long, default_value_t = 1, value_name = "N")]
        from: u64,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("noctegis: error: {error}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<u8> {
    let cli = Cli::parse();
    let home = NoctegisHome::resolve(cli.home)?;

    match cli.command {
        CliCommand::Init { force } => cmd_init(&home, force),
        CliCommand::Firewall { command } => cmd_firewall(&home, command),
        CliCommand::Decoy { command } => cmd_decoy(&home, command),
        CliCommand::Agent { command } => cmd_agent(&home, command),
        CliCommand::Audit { command } => cmd_audit(&home, command),
        CliCommand::Doctor => cmd_doctor(&home),
    }
}

fn cmd_init(home: &NoctegisHome, force: bool) -> Result<u8> {
    let had_audit_events = force
        && fs::metadata(home.audit_path())
            .map(|meta| meta.len() > 0)
            .unwrap_or(false);
    let report = home.initialize(force)?;
    if report.key_created && had_audit_events {
        eprintln!(
            "warning: existing audit.jsonl events were signed with the previous master.key; \
             run `noctegis audit verify` or archive audit.jsonl before appending new events"
        );
    }
    println!("Noctegis home: {}", home.root().display());
    println!(
        "policy: {} ({})",
        home.policy_path().display(),
        if report.policy_created {
            "created"
        } else {
            "existing, kept"
        }
    );
    println!(
        "master key: {} ({})",
        home.master_key_path().display(),
        if report.key_created {
            "created, mode 0600"
        } else {
            "existing, kept"
        }
    );
    if report.key_created {
        println!("Keep master.key private: it derives every decoy identity on this machine.");
    }
    println!(
        "Next: `noctegis doctor`, then `noctegis firewall serve` and `noctegis agent run -- <command>`."
    );
    Ok(0)
}

fn cmd_firewall(home: &NoctegisHome, command: FirewallCommand) -> Result<u8> {
    let policy = home.load_policy()?;
    match command {
        FirewallCommand::Check { hosts } => {
            let engine = EgressEngine::from_policy(&policy)?;
            let mut any_denied = false;
            for host in &hosts {
                let decision = engine.evaluate(host);
                let rule = decision
                    .rule
                    .as_ref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default();
                println!(
                    "{:<5} {} ({}{})",
                    decision.action.as_str().to_ascii_uppercase(),
                    decision.host,
                    decision.reason,
                    rule
                );
                if !decision.allowed() {
                    any_denied = true;
                }
            }
            Ok(if any_denied { EXIT_EGRESS_DENIED } else { 0 })
        }
        FirewallCommand::Serve {
            listen,
            allow_non_loopback,
        } => {
            let listen = listen.unwrap_or_else(|| policy.proxy.listen.clone());
            let addr: SocketAddr = listen
                .parse()
                .map_err(|e| Error::Config(format!("invalid listen address {listen:?}: {e}")))?;
            if !addr.ip().is_loopback() && !allow_non_loopback {
                return Err(Error::Config(format!(
                    "refusing to bind non-loopback address {addr} without --allow-non-loopback \
                     (the Phase 1 proxy has no authentication and would be an open proxy)"
                )));
            }
            let server = ProxyServer::bind(addr, &policy, home.clone())?;
            let bound = server.local_addr()?;
            eprintln!(
                "noctegis: firewall proxy listening on http://{bound} (point HTTP_PROXY/HTTPS_PROXY here; Ctrl-C to stop)"
            );
            server.serve(Arc::new(AtomicBool::new(false)))?;
            Ok(0)
        }
    }
}

fn cmd_decoy(home: &NoctegisHome, command: DecoyCommand) -> Result<u8> {
    match command {
        DecoyCommand::Bundle { app } => {
            let broker = DecoyBroker::load(home)?;
            let bundle = broker.bundle_for(&app, now_unix_secs())?;
            append_event(
                home,
                &AuditEvent::new("decoy", "cli", "issue", &bundle.app, "allow", "bundle"),
            )?;
            println!("{}", serde_json::to_string_pretty(&bundle)?);
            Ok(0)
        }
        DecoyCommand::Get { app, kind } => {
            let kind = DecoyKind::parse(&kind)?;
            let broker = DecoyBroker::load(home)?;
            let bundle = broker.bundle_for(&app, now_unix_secs())?;
            append_event(
                home,
                &AuditEvent::new("decoy", "cli", "issue", &bundle.app, "allow", kind.as_str()),
            )?;
            println!("{}", bundle.value(kind));
            Ok(0)
        }
        DecoyCommand::Serve { socket } => {
            let socket_path = socket.clone().unwrap_or_else(|| home.decoy_socket_path());
            // Validate prerequisites before announcing readiness.
            let _ = DecoyBroker::load(home)?;
            home.ensure_root()?;
            eprintln!(
                "noctegis: decoy broker listening on unix://{} (JSON lines; Ctrl-C to stop)",
                socket_path.display()
            );
            serve_decoy_broker(home, socket, Arc::new(AtomicBool::new(false)))?;
            Ok(0)
        }
    }
}

fn cmd_agent(home: &NoctegisHome, command: AgentCommand) -> Result<u8> {
    let policy = home.load_policy()?;
    let AgentCommand::Run {
        workdir,
        timeout,
        allow_read,
        command,
    } = command;

    let timeout_secs = timeout.unwrap_or(policy.agent.timeout_secs);
    let workdir = workdir.unwrap_or_else(|| home.default_workspace());
    let mut read_only_paths: Vec<PathBuf> = policy
        .agent
        .read_only_paths
        .iter()
        .map(PathBuf::from)
        .collect();
    read_only_paths.extend(allow_read);

    let spec = SandboxSpec {
        workdir,
        timeout_secs,
        read_only_paths,
        protected_root: Some(home.root().to_path_buf()),
        command,
    };
    let target = program_label(&spec.command[0]);

    match run_sandboxed(&spec) {
        Ok(outcome) => {
            let reason = if outcome.timed_out {
                "timeout".to_string()
            } else if let Some(code) = outcome.exit_code {
                format!("exit_code={code}")
            } else {
                format!("signal={}", outcome.signal.unwrap_or(0))
            };
            append_event(
                home,
                &AuditEvent::new("agent", "cli", "run", &target, "allow", &reason),
            )?;
            if outcome.timed_out {
                eprintln!(
                    "noctegis: sandboxed command timed out after {timeout_secs}s and was killed"
                );
            }
            Ok(outcome.shell_exit_code().clamp(0, 255) as u8)
        }
        Err(error) => {
            let _ = append_event(
                home,
                &AuditEvent::new("agent", "cli", "run", &target, "deny", "sandbox_error"),
            );
            Err(error)
        }
    }
}

fn program_label(command: &str) -> String {
    Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("command")
        .to_string()
}

fn cmd_audit(home: &NoctegisHome, command: AuditCommand) -> Result<u8> {
    match command {
        AuditCommand::Tail { limit } => {
            for event in read_tail(home, limit)? {
                println!("{}", serde_json::to_string(&event)?);
            }
            Ok(0)
        }
        AuditCommand::Verify { from } => {
            let report = verify_audit(home, from)?;
            if report.legacy_events == 0 && report.chained_events == 0 {
                println!("audit verify: OK (no audit events)");
                return Ok(0);
            }
            println!("audit verify: OK");
            println!(
                "  events: {} chained, {} legacy (unchained)",
                report.chained_events, report.legacy_events
            );
            if let (Some(first), Some(last)) = (report.first_seq, report.last_seq) {
                println!("  sequence: {first}..{last}");
            }
            if let Some(head) = &report.head_hash {
                println!("  head: {head}");
            }
            if report.partial_prefix {
                println!(
                    "  note: started at sequence {from}; the link to preceding events was not checked"
                );
            }
            if report.legacy_events > 0 {
                println!(
                    "  note: legacy events before the chain are readable but not HMAC-protected"
                );
            }
            println!(
                "  scope: local consistency only; record the head hash externally to detect tail truncation or whole-file replacement"
            );
            Ok(0)
        }
    }
}

fn cmd_doctor(home: &NoctegisHome) -> Result<u8> {
    println!("Noctegis doctor");
    println!("  home: {}", home.root().display());
    if !home.is_initialized() {
        println!("  status: NOT INITIALIZED — run `noctegis init` first");
        return Ok(1);
    }

    let permission_issues = home.permission_issues();
    if permission_issues.is_empty() {
        println!(
            "  home permissions: OK (owner-only home, 0600 key/audit, policy not group/world-writable)"
        );
    } else {
        for issue in &permission_issues {
            println!("  home permissions: FAILED — {issue}");
        }
        return Ok(1);
    }

    let policy = match home.load_policy() {
        Ok(policy) => {
            println!(
                "  policy: OK (proxy listen {}, egress default {}, telemetry block {}, DLP {})",
                policy.proxy.listen,
                policy.egress.default_action.as_str(),
                if policy.egress.block_telemetry {
                    "on"
                } else {
                    "off"
                },
                if policy.dlp.block_secrets {
                    "on"
                } else {
                    "off"
                }
            );
            if let Ok(addr) = policy.proxy.listen.parse::<SocketAddr>() {
                if !addr.ip().is_loopback() {
                    println!(
                        "  warning: proxy.listen {addr} is not a loopback address; `firewall serve` \
                         requires --allow-non-loopback and the Phase 1 proxy has no authentication, \
                         so do not expose it beyond this host"
                    );
                }
            }
            policy
        }
        Err(error) => {
            println!("  policy: FAILED — {error}");
            return Ok(1);
        }
    };

    match DecoyBroker::load(home) {
        Ok(broker) => match broker.bundle_for("doctor", now_unix_secs()) {
            Ok(_) => println!(
                "  decoy broker: OK (256-bit master key, rotation every {}s)",
                broker.ttl_secs()
            ),
            Err(error) => {
                println!("  decoy broker: FAILED — {error}");
                return Ok(1);
            }
        },
        Err(error) => {
            println!("  decoy broker: FAILED — {error}");
            return Ok(1);
        }
    }

    let workdir = home.root().join("doctor-workspace");
    let _ = fs::remove_dir_all(&workdir);
    let spec = SandboxSpec {
        workdir: workdir.clone(),
        timeout_secs: 10,
        read_only_paths: Vec::new(),
        protected_root: Some(home.root().to_path_buf()),
        command: vec!["/bin/true".to_string()],
    };
    let sandbox_result = run_sandboxed(&spec);
    let _ = fs::remove_dir_all(&workdir);
    match sandbox_result {
        Ok(outcome) if !outcome.timed_out && outcome.exit_code == Some(0) => {
            println!(
                "  sandbox self-test: OK (Landlock filesystem allowlist + user/network namespaces)"
            );
        }
        Ok(outcome) => {
            println!("  sandbox self-test: FAILED — unexpected outcome {outcome:?}");
            return Ok(1);
        }
        Err(error) => {
            println!("  sandbox self-test: FAILED — {error}");
            return Ok(1);
        }
    }

    let _ = policy;
    println!("  result: all checks passed");
    Ok(0)
}
