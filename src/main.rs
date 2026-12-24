mod adb;
mod dump;
mod gui;
mod manifest;
mod metadata;
mod native;
mod state;

use dump::{dump_apk, read_apk_manifest, sha256_file, ApkInfo, DumpOptions};
use state::{DumpRecord, State};
use std::fs;
use std::path::PathBuf;
use std::process::exit;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_PACKAGE: &str = "com.playgilla.gilla";
const DEFAULT_INTERVAL: u64 = 10;
const INCOMPLETE_RETRY_SECS: u64 = 60;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogKind {
    Info,
    Warning,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    ReleaseFound,
    Retrying,
    Pulling,
    Pulled,
    Dumping,
}

struct ProgressLine {
    text: String,
    kind: LogKind,
    stage: Option<Stage>,
}

impl ProgressLine {
    fn info(text: impl Into<String>, stage: Option<Stage>) -> Self {
        ProgressLine {
            text: text.into(),
            kind: LogKind::Info,
            stage,
        }
    }

    fn warning(text: impl Into<String>) -> Self {
        ProgressLine {
            text: text.into(),
            kind: LogKind::Warning,
            stage: None,
        }
    }
}

#[derive(Clone)]
struct Config {
    out_dir: PathBuf,
    package: String,
    once: bool,
    interval: u64,
    adb: String,
    serial: Option<String>,
    force: bool,
    apk: Option<PathBuf>,
    no_decrypt: bool,
    verbose: bool,
    gui: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            out_dir: PathBuf::from("gilla-dumps"),
            package: DEFAULT_PACKAGE.to_string(),
            once: false,
            interval: DEFAULT_INTERVAL,
            adb: std::env::var("ADB").unwrap_or_else(|_| "adb".to_string()),
            serial: None,
            force: false,
            apk: None,
            no_decrypt: false,
            verbose: false,
            gui: false,
        }
    }
}

fn print_help() {
    println!(
        "Gilla Dumper - automatic Quest Gilla puller and dumper

USAGE:
    gilla-dumper                  Open the graphical app
    gilla-dumper --gui [OPTIONS]  Open the graphical app with settings
    gilla-dumper [OPTIONS]        Command-line mode

OPTIONS:
    -o, --out <DIR>        Output directory [default: ./gilla-dumps]
        --package <NAME>   Android package name [default: com.playgilla.gilla]
        --gui              Open the graphical app
        --once             Command line: check once, pull/dump if needed, then exit
        --watch            Command line: keep watching for headset and new builds
        --interval <SECS>  Poll interval in seconds [default: 10]
        --adb <PATH>       adb executable [default: adb or $ADB]
    -s, --serial <SERIAL>  Select a specific adb device
        --force            Pull and dump even if this build is already dumped
        --apk <FILE>       Dump a local APK without a headset (command line)
        --no-decrypt       Skip Gilla metadata decryption (basic APK dump only)
    -v, --verbose          More details (command line)
    -h, --help             Show this help
    -V, --version          Show version

With no arguments the app opens a window. The window watches for a Quest
headset, reads the installed Gilla version, and pulls the APK only when that
build is not already dumped. After a pull it dumps the APK and decrypts the
Gilla metadata automatically. Use the window buttons to start, stop, or check
now. Command-line mode gives the same automatic watch behavior."
    );
}

fn parse_config() -> Result<Config, String> {
    let mut cfg = Config::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        cfg.gui = true;
        return Ok(cfg);
    }
    let mut cli_action = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut next_value = |name: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("option {name} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                exit(0);
            }
            "-V" | "--version" => {
                println!("gilla-dumper {}", env!("CARGO_PKG_VERSION"));
                exit(0);
            }
            "-o" | "--out" => cfg.out_dir = PathBuf::from(next_value("--out")?),
            "--package" => cfg.package = next_value("--package")?,
            "--gui" => cfg.gui = true,
            "--once" => {
                cfg.once = true;
                cli_action = true;
            }
            "--watch" => {
                cfg.once = false;
                cli_action = true;
            }
            "--interval" | "--poll" => {
                let text = next_value("--interval")?;
                cfg.interval = text
                    .parse::<u64>()
                    .map_err(|_| format!("invalid interval: {text}"))?;
            }
            "--adb" => cfg.adb = next_value("--adb")?,
            "-s" | "--serial" => cfg.serial = Some(next_value("--serial")?),
            "--force" => cfg.force = true,
            "--apk" => {
                cfg.apk = Some(PathBuf::from(next_value("--apk")?));
                cli_action = true;
            }
            "--no-decrypt" => cfg.no_decrypt = true,
            "-v" | "--verbose" => cfg.verbose = true,
            other => return Err(format!("unknown option: {other} (use --help)")),
        }
    }
    if cfg.gui && cli_action {
        return Err(
            "use --gui alone or with settings options; do not mix it with --once, --watch or --apk"
                .to_string(),
        );
    }
    Ok(cfg)
}

fn version_from_filename(path: &std::path::Path) -> Option<u32> {
    let stem = path.file_stem()?.to_string_lossy();
    let digits: String = stem
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    let digits: String = digits.chars().rev().collect();
    digits.parse().ok()
}

fn run_local_apk(cfg: &Config) -> Result<(), String> {
    let path = cfg.apk.as_ref().expect("apk path set");
    let manifest = read_apk_manifest(path).unwrap_or_else(|err| {
        eprintln!("warning: could not read AndroidManifest.xml: {err}");
        Default::default()
    });
    let package = manifest
        .package
        .unwrap_or_else(|| "local.gilla".to_string());
    let version_code = manifest
        .version_code
        .or_else(|| version_from_filename(path))
        .unwrap_or(0);
    let version_name = manifest
        .version_name
        .unwrap_or_else(|| "unknown".to_string());
    let info = ApkInfo {
        package: package.clone(),
        version_code,
        version_name: version_name.clone(),
        remote_path: String::new(),
        remote_size: 0,
        apk_path: path.clone(),
        apk_sha256: String::new(),
    };
    println!(
        "Dumping local APK {} (package {}, build {}, version {})",
        path.display(),
        package,
        version_code,
        version_name
    );
    let options = DumpOptions {
        no_decrypt: cfg.no_decrypt,
        verbose: cfg.verbose,
    };
    let outcome = dump_apk(&info, &cfg.out_dir, &options)?;
    let dump_dir = cfg
        .out_dir
        .join(&package)
        .join(format!("dump-{version_code}"));
    println!(
        "Dump complete: {} (metadata decrypted: {}, strings: {}, Gilla symbols: {})",
        dump_dir.display(),
        outcome.metadata_decrypted,
        outcome.strings,
        outcome.gilla_symbols
    );
    for warning in &outcome.warnings {
        println!("  warning: {warning}");
    }
    Ok(())
}

fn process_once<F: FnMut(ProgressLine)>(
    cfg: &Config,
    state: &mut State,
    log: &mut F,
) -> Result<(String, bool), String> {
    let device = adb::detect_headset(&cfg.adb, cfg.serial.as_deref())?;
    let package = adb::query_package(&cfg.adb, &device.serial, &cfg.package)?;

    if !cfg.force {
        if let Some(record) = state.current_record(
            &package.package,
            package.version_code,
            &package.version_name,
            package.remote_size,
            cfg.no_decrypt,
            &cfg.out_dir,
        ) {
            return Ok((
                format!(
                    "Gilla build {} ({}) on {} is already dumped at {}; no pull needed",
                    package.version_code, package.version_name, device.serial, record.dump_dir
                ),
                false,
            ));
        }
    }

    let package_dir = cfg.out_dir.join(&package.package);
    fs::create_dir_all(&package_dir)
        .map_err(|e| format!("could not create {}: {e}", package_dir.display()))?;
    let apk_rel =
        PathBuf::from(&package.package).join(format!("gilla-{}.apk", package.version_code));
    let apk_path = cfg.out_dir.join(&apk_rel);
    let part_path = apk_path.with_extension("apk.part");
    let reuse_existing = !cfg.force
        && package.remote_size > 0
        && fs::metadata(&apk_path)
            .map(|meta| meta.is_file() && meta.len() == package.remote_size)
            .unwrap_or(false);
    let apk_sha;
    if reuse_existing {
        log(ProgressLine::info(
            format!(
                "Retrying incomplete dump of build {} ({}) using saved APK {}",
                package.version_code,
                package.version_name,
                apk_path.display()
            ),
            Some(Stage::Retrying),
        ));
        apk_sha = sha256_file(&apk_path)?;
    } else {
        log(ProgressLine::info(
            format!(
                "New Gilla release detected: build {} ({}) on headset {} ({})",
                package.version_code, package.version_name, device.serial, device.description
            ),
            Some(Stage::ReleaseFound),
        ));
        if package.split_count > 0 {
            log(ProgressLine::info(
                format!(
                    "  note: {} split APK(s) are installed; pulling base.apk only",
                    package.split_count
                ),
                None,
            ));
        }
        log(ProgressLine::info(
            format!("Pulling {} ...", package.base_path),
            Some(Stage::Pulling),
        ));
        adb::pull_file(&cfg.adb, &device.serial, &package.base_path, &part_path)?;
        if package.remote_size > 0 {
            let got = fs::metadata(&part_path)
                .map_err(|e| format!("stat pulled APK: {e}"))?
                .len();
            if got != package.remote_size {
                let _ = fs::remove_file(&part_path);
                return Err(format!(
                    "pulled APK size mismatch: got {got}, expected {}",
                    package.remote_size
                ));
            }
        }
        fs::rename(&part_path, &apk_path)
            .map_err(|e| format!("rename pulled APK to {}: {e}", apk_path.display()))?;
        apk_sha = sha256_file(&apk_path)?;
        log(ProgressLine::info(
            format!(
                "Pulled {} bytes (sha256 {})",
                fs::metadata(&apk_path).map(|m| m.len()).unwrap_or(0),
                apk_sha
            ),
            Some(Stage::Pulled),
        ));
    }

    let info = ApkInfo {
        package: package.package.clone(),
        version_code: package.version_code,
        version_name: package.version_name.clone(),
        remote_path: package.base_path.clone(),
        remote_size: package.remote_size,
        apk_path: apk_path.clone(),
        apk_sha256: apk_sha.clone(),
    };
    let options = DumpOptions {
        no_decrypt: cfg.no_decrypt,
        verbose: cfg.verbose,
    };
    log(ProgressLine::info(
        format!("Dumping build {} ...", package.version_code),
        Some(Stage::Dumping),
    ));
    let outcome = dump_apk(&info, &cfg.out_dir, &options)?;
    let dump_rel = PathBuf::from(&package.package).join(format!("dump-{}", package.version_code));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let complete = outcome.metadata_decrypted || cfg.no_decrypt;
    state.upsert_record(
        &package.package,
        DumpRecord {
            version_code: package.version_code,
            version_name: package.version_name.clone(),
            remote_path: package.base_path.clone(),
            remote_size: package.remote_size,
            apk_sha256: apk_sha.clone(),
            apk_path: apk_rel.to_string_lossy().to_string(),
            dump_dir: dump_rel.to_string_lossy().to_string(),
            completed: complete,
            metadata_decrypted: outcome.metadata_decrypted,
            no_decrypt: cfg.no_decrypt,
            strings: outcome.strings,
            gilla_symbols: outcome.gilla_symbols,
            warnings: outcome.warnings.clone(),
            dumped_at: now,
        },
    );
    state.save(&cfg.out_dir.join("state.json"))?;
    for warning in &outcome.warnings {
        log(ProgressLine::warning(format!("  warning: {warning}")));
    }
    let message = if complete {
        format!(
            "Dumped {} (build {}) to {}: metadata decrypted={}, strings={}, Gilla symbols={}",
            package.package,
            package.version_code,
            dump_rel.display(),
            outcome.metadata_decrypted,
            outcome.strings,
            outcome.gilla_symbols
        )
    } else {
        format!(
            "Incomplete dump of {} (build {}) at {}: metadata decryption failed; saved APK will be reused on retry",
            package.package,
            package.version_code,
            dump_rel.display()
        )
    };
    Ok((message, true))
}

fn run_watch(cfg: &Config) -> Result<(), String> {
    let mut cfg = cfg.clone();
    let state_path = cfg.out_dir.join("state.json");
    let mut state = State::load(&state_path);
    println!(
        "Gilla Dumper is watching for Quest headsets (output: {}). Press Ctrl-C to stop.",
        cfg.out_dir.display()
    );
    let mut last_status = String::new();
    let mut log = |line: ProgressLine| println!("{}", line.text);
    loop {
        let result = process_once(&cfg, &mut state, &mut log);
        if result.is_ok() {
            cfg.force = false;
        }
        let mut sleep_secs = cfg.interval.max(1);
        match result {
            Ok((message, dumped)) => {
                if dumped || message != last_status {
                    println!("{message}");
                    last_status = message.clone();
                }
                if message.starts_with("Incomplete dump") {
                    sleep_secs = INCOMPLETE_RETRY_SECS;
                    println!("  retrying saved APK in {INCOMPLETE_RETRY_SECS} seconds");
                }
            }
            Err(err) => {
                let message = format!("waiting: {err}");
                if message != last_status {
                    println!("{message}");
                    last_status = message;
                }
            }
        }
        std::thread::sleep(Duration::from_secs(sleep_secs));
    }
}

fn main() {
    let cfg = match parse_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            exit(2);
        }
    };
    if cfg.gui {
        if let Err(err) = gui::run_gui(cfg) {
            eprintln!("error: {err}");
            exit(1);
        }
        return;
    }
    let result = if cfg.apk.is_some() {
        run_local_apk(&cfg)
    } else if cfg.once {
        let state_path = cfg.out_dir.join("state.json");
        let mut state = State::load(&state_path);
        match process_once(&cfg, &mut state, &mut |line: ProgressLine| {
            println!("{}", line.text)
        }) {
            Ok((message, _dumped)) => {
                println!("{message}");
                Ok(())
            }
            Err(err) => Err(err),
        }
    } else {
        run_watch(&cfg)
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        exit(1);
    }
}
