//! OpenSuite-rs: a proxy-first web security testing workspace.
//! Rust port of Open Suite (https://github.com/open-web-security/open-suite).

pub mod api;
pub mod ca;
pub mod client;
pub mod collaborator;
pub mod comparer;
pub mod decoder;
pub mod extensions;
pub mod gui;
pub mod h2proxy;
pub mod http;
pub mod intruder;
pub mod proxy;
pub mod race;
pub mod report;
pub mod rules;
pub mod scanner;
pub mod scope;
pub mod sequencer;
pub mod state;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "opensuite",
    version,
    about = "Atelier de test de sécurité web, proxy-first (portage Rust d'Open Suite)"
)]
struct Cli {
    /// Dossier des données (CA, projets)
    #[arg(long, global = true, env = "OPENSUITE_DATA")]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    run: RunArgs,
}

#[derive(clap::Args, Clone)]
struct RunArgs {
    /// Adresse d'écoute du proxy
    #[arg(long, default_value = "127.0.0.1:8080", env = "OPENSUITE_PROXY")]
    proxy: SocketAddr,
    /// Adresse d'écoute de l'interface web (boucle locale uniquement, sauf --allow-remote-ui)
    #[arg(long, default_value = "127.0.0.1:8090", env = "OPENSUITE_UI")]
    ui: SocketAddr,
    /// Fichier de projet : chargé au démarrage s'il existe, enregistré automatiquement
    #[arg(long)]
    project: Option<PathBuf>,
    /// Jeton d'API fixe (par défaut : aléatoire à chaque lancement)
    #[arg(long, env = "OPENSUITE_TOKEN")]
    token: Option<String>,
    /// Autorise l'interface sur une adresse non locale (déconseillé)
    #[arg(long)]
    allow_remote_ui: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Ouvre l'interface dans une fenêtre d'application (par défaut au double-clic)
    Gui(RunArgs),
    /// Lance le proxy et l'interface web, en affichant l'URL (sans fenêtre)
    Run(RunArgs),
    /// Scan sans interface : crawl + audit, rapport, code de sortie pour la CI
    Scan {
        /// URL de départ
        url: String,
        #[arg(long, value_enum, default_value = "balanced")]
        tier: TierArg,
        /// Préfixe d'URL du périmètre (répétable). Par défaut : l'origine de départ
        #[arg(long)]
        scope: Vec<String>,
        /// En-tête ajouté à chaque requête, ex. "Cookie: session=..." (répétable)
        #[arg(long = "header", short = 'H')]
        headers: Vec<String>,
        /// Tester aussi les cookies comme points d'injection
        #[arg(long)]
        cookies: bool,
        /// Rapport HTML
        #[arg(long)]
        html: Option<PathBuf>,
        /// Rapport JSON
        #[arg(long)]
        json: Option<PathBuf>,
        /// Code de sortie 2 si un problème atteint cette sévérité
        #[arg(long, value_enum, default_value = "high")]
        fail_on: FailOn,
        /// Délai max par requête (s)
        #[arg(long, default_value_t = 20)]
        timeout: u64,
        /// Active le Collaborator (détection SSRF/hors-bande) sur cette adresse
        /// HTTP, ex. 0.0.0.0:8070. Pour un vrai test public, exposez ce port.
        #[arg(long)]
        collab_http: Option<String>,
        /// Domaine wildcard du Collaborator (schéma par sous-domaine), ex. oob.exemple.fr
        #[arg(long)]
        collab_domain: Option<String>,
        /// Adresse d'écoute DNS du Collaborator, ex. 0.0.0.0:53
        #[arg(long)]
        collab_dns: Option<String>,
        /// IP publique renvoyée dans les réponses DNS du Collaborator
        #[arg(long)]
        collab_answer_ip: Option<String>,
    },
    /// Exporte le certificat de la CA (PEM)
    Ca {
        /// Fichier de sortie (sinon : sortie standard)
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum TierArg {
    Lightweight,
    Fast,
    Balanced,
    Deep,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    High,
    Medium,
    Low,
    Info,
    Never,
}

fn data_dir(cli: &Option<PathBuf>) -> PathBuf {
    cli.clone().unwrap_or_else(|| {
        dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("opensuite-rs")
    })
}

fn random_token() -> String {
    use rand::Rng;
    let mut b = [0u8; 18];
    rand::thread_rng().fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub async fn cli_main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "opensuite=info".into()),
        )
        .with_target(false)
        .init();
    let cli = Cli::parse();
    let dir = data_dir(&cli.data_dir);
    match cli.cmd {
        Some(Cmd::Ca { out }) => {
            let ca = ca::CertificateAuthority::load_or_create(&dir)?;
            match out {
                Some(p) => std::fs::write(&p, ca.ca_pem())?,
                None => print!("{}", ca.ca_pem()),
            }
            Ok(())
        }
        Some(Cmd::Scan {
            url,
            tier,
            scope,
            headers,
            cookies,
            html,
            json,
            fail_on,
            timeout,
            collab_http,
            collab_domain,
            collab_dns,
            collab_answer_ip,
        }) => {
            let collab = CollabOpts {
                http: collab_http,
                domain: collab_domain,
                dns: collab_dns,
                answer_ip: collab_answer_ip,
            };
            headless_scan(
                dir, url, tier, scope, headers, cookies, html, json, fail_on, timeout, collab,
            )
            .await
        }
        Some(Cmd::Gui(args)) => run(dir, args, true).await,
        Some(Cmd::Run(args)) => run(dir, args, false).await,
        // No subcommand (e.g. a double-click) opens the GUI window.
        None => run(dir, cli.run, true).await,
    }
}

async fn run(dir: PathBuf, args: RunArgs, gui: bool) -> Result<()> {
    if !args.ui.ip().is_loopback() && !args.allow_remote_ui {
        anyhow::bail!("l'interface doit écouter sur la boucle locale (utilisez --allow-remote-ui pour forcer)");
    }
    let ca = ca::CertificateAuthority::load_or_create(&dir).context("CA")?;
    let token = args.token.clone().unwrap_or_else(random_token);
    let app = state::App::new(ca, dir.clone(), token.clone());

    if let Some(p) = &args.project {
        if p.exists() {
            app.load_project(p)
                .with_context(|| format!("chargement de {}", p.display()))?;
            tracing::info!("projet chargé : {}", p.display());
        } else {
            *app.project_path.write().unwrap() = Some(p.clone());
        }
        // autosave every minute
        let a = app.clone();
        let path = p.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let a2 = a.clone();
                let p2 = path.clone();
                if let Ok(Err(e)) = tokio::task::spawn_blocking(move || a2.save_project(&p2)).await
                {
                    tracing::warn!("sauvegarde automatique : {e:#}");
                }
            }
        });
    }

    // correlate out-of-band callbacks (SSRF probes) into issues
    scanner::spawn_oob_correlator(app.clone());

    let proxy_app = app.clone();
    let proxy_addr = args.proxy;
    let proxy = tokio::spawn(async move { proxy::run(proxy_app, proxy_addr).await });

    let router = api::router(api::Ctx {
        app: app.clone(),
        proxy_addr,
    });
    // In GUI mode the window is handed the exact URL, so an ephemeral random
    // port avoids clashing with another instance.
    let ui_bind = if gui && args.ui.port() == 8090 {
        std::net::SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        args.ui
    };
    let listener = tokio::net::TcpListener::bind(ui_bind)
        .await
        .with_context(|| format!("écoute sur {ui_bind}"))?;
    let ui_addr = listener.local_addr().unwrap_or(ui_bind);
    let ui_url = format!("http://{ui_addr}/#token={token}");
    println!();
    println!("  OpenSuite-rs {}", env!("CARGO_PKG_VERSION"));
    println!(
        "  Proxy      : http://{}  (certificat CA : http://opensuite/ via le proxy)",
        args.proxy
    );
    println!("  Interface  : {ui_url}");
    println!("  Données    : {}", dir.display());
    println!();
    let ui = tokio::spawn(async move { axum::serve(listener, router).await });

    // GUI mode: open the UI in a dedicated application window once the server
    // is accepting, and treat closing that window as a request to quit.
    let window = if gui {
        wait_until_ready(ui_addr).await;
        let profile = dir.join("gui-profile");
        match gui::open(&ui_url, &profile) {
            Ok(gui::Opened::Window(child)) => {
                println!("Fenêtre de l'application ouverte. Fermez-la pour quitter.");
                Some(child)
            }
            Ok(gui::Opened::Browser) => {
                println!("Aucun navigateur compatible trouvé : interface ouverte dans le navigateur par défaut.");
                None
            }
            Err(e) => {
                eprintln!(
                    "Impossible d'ouvrir la fenêtre ({e}). Ouvrez l'URL ci-dessus manuellement."
                );
                None
            }
        }
    } else {
        None
    };
    let window_closed = window_wait(window);

    tokio::select! {
        r = proxy => { r??; }
        r = ui => { r??; }
        _ = window_closed => {}
        _ = shutdown_signal() => {}
    }
    // bind first: a guard held in the `if let` would deadlock save_project
    let path = app.project_path.read().unwrap().clone();
    if let Some(p) = path {
        match app.save_project(&p) {
            Ok(()) => println!("Projet enregistré : {}", p.display()),
            Err(e) => eprintln!("Échec de l'enregistrement du projet : {e:#}"),
        }
    }
    Ok(())
}

/// Resolves when the UI socket starts accepting, or after a short timeout.
async fn wait_until_ready(addr: std::net::SocketAddr) {
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

/// A future that resolves when the app window process exits. When there is no
/// window (console or browser-fallback mode) it never resolves.
async fn window_wait(window: Option<std::process::Child>) {
    match window {
        Some(mut child) => {
            let _ = tokio::task::spawn_blocking(move || child.wait()).await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Ctrl-C, or SIGTERM (systemd, docker stop, kill).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

struct CollabOpts {
    http: Option<String>,
    domain: Option<String>,
    dns: Option<String>,
    answer_ip: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn headless_scan(
    dir: PathBuf,
    url: String,
    tier: TierArg,
    scope: Vec<String>,
    headers: Vec<String>,
    cookies: bool,
    html: Option<PathBuf>,
    json: Option<PathBuf>,
    fail_on: FailOn,
    timeout: u64,
    collab: CollabOpts,
) -> Result<()> {
    let ca = ca::CertificateAuthority::load_or_create(&dir)?;
    let app = state::App::new(ca, dir, random_token());
    let collab_on = collab.http.is_some();
    if let Some(http) = collab.http {
        *app.collab.config.write().unwrap() = collaborator::CollabConfig {
            enabled: true,
            domain: collab.domain.unwrap_or_default(),
            http_bind: http,
            dns_bind: collab.dns.unwrap_or_default(),
            answer_ip: collab.answer_ip.unwrap_or_default(),
        };
        app.collab.restart().context("démarrage du Collaborator")?;
        scanner::spawn_oob_correlator(app.clone());
        eprintln!("Collaborator actif pour la détection hors-bande (SSRF).");
    }
    {
        let mut c = app.config.write().unwrap();
        c.timeout_secs = timeout;
        for s in &scope {
            c.scope.include.push(
                scope::Rule::prefix(s, false)
                    .with_context(|| format!("périmètre invalide : {s}"))?,
            );
        }
    }
    let tier = match tier {
        TierArg::Lightweight => scanner::Tier::Lightweight,
        TierArg::Fast => scanner::Tier::Fast,
        TierArg::Balanced => scanner::Tier::Balanced,
        TierArg::Deep => scanner::Tier::Deep,
    };
    let id = scanner::start(
        app.clone(),
        scanner::ScanRequest {
            url: url.clone(),
            tier,
            crawl: true,
            audit: true,
            cookies,
            headers,
        },
    )?;
    let mut last = String::new();
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (done, line) = {
            let scans = app.scans.read().unwrap();
            let s = &scans[&id];
            let line = format!(
                "[{}] pages : {}  audit : {}/{}  requêtes : {}  problèmes : {}",
                s.state,
                s.crawled,
                s.audited,
                s.to_audit,
                s.requests,
                app.issues.read().unwrap().len()
            );
            (
                matches!(s.state.as_str(), "finished" | "failed" | "cancelled"),
                line,
            )
        };
        if line != last {
            eprintln!("{line}");
            last = line;
        }
        if done {
            break;
        }
    }
    // let late out-of-band callbacks arrive and be correlated
    if collab_on {
        eprintln!("Attente des rappels hors-bande (5 s)…");
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    if let Some(msg) = app
        .scans
        .read()
        .unwrap()
        .get(&id)
        .map(|s| s.message.clone())
        .filter(|m| !m.is_empty())
    {
        eprintln!("{msg}");
    }
    let issues = report::sorted(&app.issues.read().unwrap());
    for i in &issues {
        println!(
            "{:<12} {:<45} {}{} {}",
            report::severity_fr(i.severity),
            i.name,
            i.origin,
            i.path,
            i.parameter.clone().unwrap_or_default()
        );
    }
    if let Some(p) = html {
        std::fs::write(
            &p,
            report::html(&app, &format!("Rapport de sécurité — {url}")),
        )?;
        eprintln!("Rapport HTML : {}", p.display());
    }
    if let Some(p) = json {
        std::fs::write(&p, serde_json::to_vec_pretty(&issues)?)?;
        eprintln!("Rapport JSON : {}", p.display());
    }
    let threshold = match fail_on {
        FailOn::High => Some(state::Severity::High),
        FailOn::Medium => Some(state::Severity::Medium),
        FailOn::Low => Some(state::Severity::Low),
        FailOn::Info => Some(state::Severity::Information),
        FailOn::Never => None,
    };
    if let Some(t) = threshold {
        if issues.iter().any(|i| i.severity >= t) {
            std::process::exit(2);
        }
    }
    let _ = Arc::strong_count(&app);
    Ok(())
}
