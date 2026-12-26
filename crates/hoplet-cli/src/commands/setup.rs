//! `hoplet setup <url>` — initialize a freshly installed (or headless) Hoplet server
//! from the terminal without needing a browser.

use std::io::{IsTerminal, Write};

use clap::Args;
use hoplet_api::{DeviceLoginRequest, SetupRequest};
use hoplet_client::{Client, ClientOptions};
use serde_json::json;

use crate::config::{Config, Context, normalize_url};
use crate::error::{CliError, CliResult};
use crate::output::{OutputOpts, label, print_structured};

#[derive(Args)]
pub struct SetupArgs {
    /// Server address, e.g. https://hoplet.example.com or http://127.0.0.1:7460
    pub url: String,
    /// One-time setup token printed by `hoplet-server setup-token`.
    #[arg(long, env = "HOPLET_SETUP_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
    /// Owner display name.
    #[arg(long)]
    pub name: Option<String>,
    /// Owner email address.
    #[arg(long)]
    pub email: Option<String>,
    /// Owner password (at least 10 characters). Prefer interactive prompt or `HOPLET_SETUP_PASSWORD`.
    #[arg(long, env = "HOPLET_SETUP_PASSWORD", hide_env_values = true)]
    pub password: Option<String>,
    /// Organization name.
    #[arg(long)]
    pub org: Option<String>,
    /// Optional context name to save locally after setup completes.
    #[arg(long)]
    pub context_name: Option<String>,
    /// Pin a self-signed / Private CA TLS certificate SHA-256 fingerprint (for `--tls internal` servers).
    #[arg(long)]
    pub tls_pin: Option<String>,
}

/// Resolves an optional SHA-256 TLS certificate pin for HTTPS servers using
/// self-signed / Private CA certificates (`--tls internal`), prompting for
/// Trust-On-First-Use (TOFU) confirmation when interactive.
pub(crate) async fn resolve_tls_pin(
    url: &str,
    explicit_pin: Option<&str>,
    auto_accept: bool,
) -> CliResult<Option<String>> {
    if let Some(pin) = explicit_pin.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(pin.to_string()));
    }
    if !url.starts_with("https://") {
        return Ok(None);
    }
    let probe = hoplet_client::probe_tls(url).await?;
    if !probe.is_https || probe.trusted_by_roots {
        return Ok(None);
    }
    let fp = probe.fingerprint_sha256.ok_or_else(|| {
        CliError::network(
            "server presented an untrusted TLS certificate without a readable fingerprint",
        )
    })?;
    if auto_accept {
        eprintln!("Trusting and pinning self-signed TLS certificate (--yes): {fp}");
        return Ok(Some(fp));
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError::message(format!(
            "server uses a self-signed / Private CA certificate (SHA-256: {fp}). Re-run interactively to confirm, or pass --tls-pin {fp}"
        )));
    }
    eprintln!("\nSelf-signed / Private CA certificate detected for {url}");
    eprintln!("  Leaf certificate SHA-256: {fp}");
    eprint!("Trust and pin this certificate? [y/N]: ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let ans = answer.trim().to_ascii_lowercase();
    if ans == "y" || ans == "yes" {
        Ok(Some(fp))
    } else {
        Err(CliError::message(
            "aborted: TLS certificate was not trusted",
        ))
    }
}

fn validate_setup_email(email: &str) -> CliResult<()> {
    let e = email.trim();
    let ok = e.len() <= 254
        && e.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        })
        && !e.chars().any(char::is_whitespace);
    if ok {
        Ok(())
    } else {
        Err(CliError::message("enter a valid owner email address"))
    }
}

fn validate_setup_password(password: &str) -> CliResult<()> {
    if password.chars().count() < 10 {
        return Err(CliError::message("password must be at least 10 characters"));
    }
    if password.len() > 256 {
        return Err(CliError::message("password must be at most 256 bytes"));
    }
    Ok(())
}

fn prompt_line(label_text: &str) -> CliResult<String> {
    if !std::io::stdin().is_terminal() {
        return Err(CliError::message(format!(
            "missing required value for {label_text} in non-interactive mode"
        )));
    }
    eprint!("{label_text}: ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn prompt_secret(label_text: &str) -> CliResult<String> {
    if !std::io::stdin().is_terminal() {
        return Err(CliError::message(format!(
            "missing required value for {label_text} in non-interactive mode"
        )));
    }
    eprint!("{label_text}: ");
    std::io::stderr().flush().ok();
    console::Term::stderr()
        .read_secure_line()
        .map_err(|e| CliError::message(format!("could not read {label_text}: {e}")))
}

pub async fn run(
    config: &mut Config,
    args: SetupArgs,
    insecure: bool,
    verbose: bool,
    out: OutputOpts,
) -> CliResult<()> {
    let url = normalize_url(&args.url, insecure)?;
    let pinned_tls = resolve_tls_pin(url.as_str(), args.tls_pin.as_deref(), out.yes).await?;
    let mut opts = ClientOptions::new(url.as_str());
    opts.pinned_tls_sha256 = pinned_tls.clone();
    opts.verbose = verbose;
    opts.user_agent = concat!("hoplet-cli/", env!("CARGO_PKG_VERSION")).into();
    let client = Client::build(opts)?;

    let status = client.setup_status().await?;
    if status.setup_complete {
        return Err(CliError::conflict(
            "this server is already initialized; sign in with `hoplet login` instead",
        ));
    }

    let token = match args.token {
        Some(t) => t,
        None => prompt_secret(
            "One-time setup token (from `sudo -u hoplet hoplet-server --data-dir /var/lib/hoplet setup-token`)",
        )?,
    };
    if token.trim().is_empty() {
        return Err(CliError::message("setup token cannot be empty"));
    }
    let org_name = match args.org {
        Some(o) => o,
        None => prompt_line("Organization name")?,
    };
    if org_name.trim().is_empty() {
        return Err(CliError::message("organization name cannot be empty"));
    }
    let name = match args.name {
        Some(n) => n,
        None => prompt_line("Owner name")?,
    };
    if name.trim().is_empty() {
        return Err(CliError::message("owner name cannot be empty"));
    }
    let email = match args.email {
        Some(e) => e,
        None => prompt_line("Owner email")?,
    };
    validate_setup_email(&email)?;
    let password = match args.password {
        Some(p) => {
            validate_setup_password(&p)?;
            p
        }
        None => {
            let pw = prompt_secret("Owner password (min 10 chars)")?;
            validate_setup_password(&pw)?;
            let confirm = prompt_secret("Confirm owner password")?;
            if pw != confirm {
                return Err(CliError::message("passwords do not match"));
            }
            pw
        }
    };

    let me = client
        .complete_setup(&SetupRequest {
            token: token.trim().to_string(),
            name: name.trim().to_string(),
            email: email.trim().to_string(),
            password: password.clone(),
            org_name: org_name.trim().to_string(),
        })
        .await?;

    // Mint a device token right away so this CLI context is immediately signed in.
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "cli".into());
    let paired = client
        .device_login(&DeviceLoginRequest {
            email: email.trim().to_string(),
            password,
            code: None,
            challenge_token: None,
            new_password: None,
            device_name: format!("{hostname} · hoplet CLI"),
        })
        .await
        .map_err(|err| {
            let base = url.as_str().trim_end_matches('/');
            CliError::message(format!(
                "Server initialized as {}, but automatic CLI login failed ({err}). Run: hoplet login {base}",
                me.user.email
            ))
        })?;

    let mut ctx = Context::basic(url.to_string(), paired.secret);
    ctx.pinned_tls_sha256 = pinned_tls;
    ctx.user = Some(me.user.email.clone());
    ctx.org = Some(me.org.name.clone());
    ctx.role = Some(label(&me.role));

    let ctx_name = args
        .context_name
        .unwrap_or_else(|| url.host_str().unwrap_or("default").to_string());
    config.contexts.insert(ctx_name.clone(), ctx.clone());
    config.current = Some(ctx_name.clone());
    config.save()?;

    if out.is_structured() {
        return print_structured(
            &json!({
                "context": ctx_name,
                "server": url.as_str().trim_end_matches('/'),
                "user": me.user,
                "organization": me.org,
                "role": me.role,
            }),
            out.format,
        );
    }
    println!(
        "Initialized {} and signed in as {} ({}). Context saved as: {ctx_name}",
        me.org.name,
        me.user.email,
        label(&me.role)
    );
    if let Ok(api) = crate::api::Client::with_options(ctx, verbose, false) {
        crate::telemetry::show_server_notice(&api).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn setup_secrets_accept_env_vars_and_hide_values() {
        let cmd = crate::Cli::command();
        let setup = cmd
            .find_subcommand("setup")
            .expect("setup subcommand exists");
        let token = setup
            .get_arguments()
            .find(|a| a.get_id() == "token")
            .expect("token arg exists");
        assert_eq!(token.get_env(), Some("HOPLET_SETUP_TOKEN".as_ref()));
        assert!(token.is_hide_env_values_set());
        let password = setup
            .get_arguments()
            .find(|a| a.get_id() == "password")
            .expect("password arg exists");
        assert_eq!(password.get_env(), Some("HOPLET_SETUP_PASSWORD".as_ref()));
        assert!(password.is_hide_env_values_set());
    }
}
