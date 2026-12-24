use crate::state::{DumpRecord, State};
use crate::{process_once, Config, LogKind, ProgressLine, Stage, INCOMPLETE_RETRY_SECS};
use eframe::egui::{self, Align, Color32, Layout, RichText, Stroke, Vec2};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const BG: Color32 = Color32::from_rgb(14, 16, 22);
const CARD: Color32 = Color32::from_rgb(24, 27, 36);
const CARD_ALT: Color32 = Color32::from_rgb(35, 40, 54);
const INPUT_BG: Color32 = Color32::from_rgb(12, 14, 20);
const BORDER: Color32 = Color32::from_rgb(48, 54, 72);
const TEXT: Color32 = Color32::from_rgb(236, 239, 246);
const MUTED: Color32 = Color32::from_rgb(150, 158, 180);
const ACCENT: Color32 = Color32::from_rgb(124, 96, 255);
const GREEN: Color32 = Color32::from_rgb(86, 214, 140);
const AMBER: Color32 = Color32::from_rgb(246, 190, 92);
const RED: Color32 = Color32::from_rgb(245, 108, 108);
const BLUE: Color32 = Color32::from_rgb(116, 172, 255);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tone {
    Info,
    Success,
    Warning,
    Error,
}

impl Tone {
    fn color(self) -> Color32 {
        match self {
            Tone::Info => TEXT,
            Tone::Success => GREEN,
            Tone::Warning => AMBER,
            Tone::Error => RED,
        }
    }
}

struct LogEntry {
    time: String,
    text: String,
    tone: Tone,
}

enum WorkerMsg {
    Wake,
    CheckNow,
    SettingsChanged,
}

enum GuiEvent {
    Log {
        text: String,
        tone: Tone,
        stage: Option<Stage>,
    },
    Outcome {
        text: String,
        tone: Tone,
        dumped: bool,
    },
    ForceConsumed,
}

pub fn run_gui(mut cfg: Config) -> Result<(), String> {
    if !cfg.out_dir.is_absolute() {
        if let Ok(cwd) = std::env::current_dir() {
            cfg.out_dir = cwd.join(&cfg.out_dir);
        }
    }
    cfg.apk = None;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Gilla Dumper")
            .with_app_id("gilla-dumper")
            .with_inner_size(egui::vec2(920.0, 800.0))
            .with_min_inner_size(egui::vec2(760.0, 680.0)),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Gilla Dumper",
        options,
        Box::new(move |cc| Ok(Box::new(GillaApp::new(cc, cfg)))),
    )
    .map_err(|e| format!("could not start the GUI: {e}"))
}

struct GillaApp {
    shared_cfg: Arc<Mutex<Config>>,
    watch_enabled: Arc<AtomicBool>,
    worker_tx: Sender<WorkerMsg>,
    events_rx: Receiver<GuiEvent>,
    logs: Vec<LogEntry>,
    status_text: String,
    status_tone: Tone,
    last_outcome_text: String,
    busy: bool,
    watching: bool,
    out_dir: String,
    interval: u64,
    serial: String,
    no_decrypt: bool,
    force: bool,
    adb: String,
    package: String,
    settings_error: Option<String>,
    latest: Option<DumpRecord>,
    latest_out_dir: PathBuf,
}

impl GillaApp {
    fn new(cc: &eframe::CreationContext<'_>, cfg: Config) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG;
        visuals.window_fill = BG;
        visuals.faint_bg_color = CARD;
        visuals.extreme_bg_color = INPUT_BG;
        visuals.override_text_color = Some(TEXT);
        visuals.selection.bg_fill = Color32::from_rgb(70, 56, 150);
        visuals.hyperlink_color = BLUE;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        visuals.widgets.inactive.bg_fill = CARD_ALT;
        visuals.widgets.inactive.weak_bg_fill = CARD_ALT;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(47, 53, 72);
        visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(47, 53, 72);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
        visuals.widgets.active.bg_fill = Color32::from_rgb(60, 67, 90);
        visuals.widgets.active.weak_bg_fill = Color32::from_rgb(60, 67, 90);
        cc.egui_ctx.set_theme(egui::ThemePreference::Dark);
        cc.egui_ctx.set_visuals_of(egui::Theme::Dark, visuals);

        let shared_cfg = Arc::new(Mutex::new(cfg.clone()));
        let watch_enabled = Arc::new(AtomicBool::new(true));
        let (worker_tx, worker_rx) = mpsc::channel::<WorkerMsg>();
        let (event_tx, events_rx) = mpsc::channel::<GuiEvent>();
        let worker_ctx = cc.egui_ctx.clone();
        let worker_cfg = shared_cfg.clone();
        let worker_watch = watch_enabled.clone();
        thread::spawn(move || {
            worker_loop(worker_ctx, worker_cfg, worker_watch, worker_rx, event_tx);
        });

        let latest = latest_record(&cfg.out_dir);
        let mut app = GillaApp {
            shared_cfg,
            watch_enabled,
            worker_tx,
            events_rx,
            logs: Vec::new(),
            status_text: "Starting watch...".to_string(),
            status_tone: Tone::Info,
            last_outcome_text: String::new(),
            busy: true,
            watching: true,
            out_dir: cfg.out_dir.to_string_lossy().to_string(),
            interval: cfg.interval.max(1),
            serial: cfg.serial.clone().unwrap_or_default(),
            no_decrypt: cfg.no_decrypt,
            force: cfg.force,
            adb: cfg.adb.clone(),
            package: cfg.package.clone(),
            settings_error: None,
            latest,
            latest_out_dir: cfg.out_dir.clone(),
        };
        app.push_log(
            "Gilla Dumper opened. Looking for a Quest headset...".to_string(),
            Tone::Info,
        );
        app
    }

    fn push_log(&mut self, text: String, tone: Tone) {
        self.logs.push(LogEntry {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            text,
            tone,
        });
        if self.logs.len() > 400 {
            self.logs.drain(0..100);
        }
    }

    fn apply_settings(&mut self) -> bool {
        let out = self.out_dir.trim();
        if out.is_empty() {
            self.settings_error = Some("Output folder cannot be empty.".to_string());
            return false;
        }
        let adb = self.adb.trim();
        if adb.is_empty() {
            self.settings_error = Some("adb path cannot be empty.".to_string());
            return false;
        }
        let package = self.package.trim();
        if package.is_empty() {
            self.settings_error = Some("Package name cannot be empty.".to_string());
            return false;
        }
        let mut dir = resolve_path(out);
        if !dir.is_absolute() {
            if let Ok(cwd) = std::env::current_dir() {
                dir = cwd.join(dir);
            }
        }
        let serial = self.serial.trim();
        let serial = if serial.is_empty() {
            None
        } else {
            Some(serial.to_string())
        };
        let interval = self.interval.max(1);
        let mut changed = false;
        if let Ok(mut guard) = self.shared_cfg.lock() {
            changed = guard.out_dir != dir
                || guard.interval != interval
                || guard.serial != serial
                || guard.no_decrypt != self.no_decrypt
                || guard.adb != adb
                || guard.package != package;
            guard.out_dir = dir.clone();
            guard.interval = interval;
            guard.serial = serial;
            guard.no_decrypt = self.no_decrypt;
            guard.force = self.force;
            guard.adb = adb.to_string();
            guard.package = package.to_string();
        }
        self.settings_error = None;
        if self.latest_out_dir != dir {
            self.latest_out_dir = dir;
            self.latest = latest_record(&self.latest_out_dir);
        }
        if changed {
            let _ = self.worker_tx.send(WorkerMsg::SettingsChanged);
        }
        true
    }

    fn process_events(&mut self) {
        loop {
            match self.events_rx.try_recv() {
                Ok(GuiEvent::Log { text, tone, stage }) => self.handle_log(text, tone, stage),
                Ok(GuiEvent::Outcome { text, tone, dumped }) => {
                    self.busy = false;
                    self.status_text = text.clone();
                    self.status_tone = tone;
                    if dumped || text != self.last_outcome_text {
                        self.last_outcome_text = text.clone();
                        self.push_log(text, tone);
                    }
                    if dumped {
                        self.refresh_latest();
                    }
                }
                Ok(GuiEvent::ForceConsumed) => {
                    self.force = false;
                }
                Err(_) => break,
            }
        }
    }

    fn handle_log(&mut self, text: String, tone: Tone, stage: Option<Stage>) {
        match stage {
            Some(Stage::ReleaseFound) => {
                self.busy = true;
                self.status_text = "New Gilla build found. Preparing to pull it...".to_string();
                self.status_tone = Tone::Info;
            }
            Some(Stage::Retrying) => {
                self.busy = true;
                self.status_text = "Retrying incomplete dump with the saved APK...".to_string();
                self.status_tone = Tone::Info;
            }
            Some(Stage::Pulling) => {
                self.busy = true;
                self.status_text = "Pulling the Gilla APK from the headset...".to_string();
                self.status_tone = Tone::Info;
            }
            Some(Stage::Pulled) => {
                self.status_text = "APK pulled. Starting the dump...".to_string();
                self.status_tone = Tone::Info;
            }
            Some(Stage::Dumping) => {
                self.busy = true;
                self.status_text = "Dumping and decrypting the Gilla build...".to_string();
                self.status_tone = Tone::Info;
            }
            None => {}
        }
        self.push_log(text, tone);
    }

    fn refresh_latest(&mut self) {
        self.latest = latest_record(&self.latest_out_dir);
    }

    fn current_out_dir(&self) -> PathBuf {
        self.shared_cfg
            .lock()
            .map(|cfg| cfg.out_dir.clone())
            .unwrap_or_else(|_| self.latest_out_dir.clone())
    }

    fn open_output_folder(&mut self) {
        let dir = self.current_out_dir();
        if let Err(err) = fs::create_dir_all(&dir) {
            self.push_log(
                format!("Could not create {}: {err}", dir.display()),
                Tone::Error,
            );
            return;
        }
        match open_path(&dir) {
            Ok(()) => self.push_log(format!("Opened {}", dir.display()), Tone::Info),
            Err(err) => self.push_log(err, Tone::Error),
        }
    }

    fn open_report(&mut self, record: &DumpRecord) {
        let path = self.latest_out_dir.join(&record.dump_dir).join("report.md");
        if !path.is_file() {
            self.push_log(format!("Report not found: {}", path.display()), Tone::Error);
            return;
        }
        match open_path(&path) {
            Ok(()) => self.push_log(format!("Opened {}", path.display()), Tone::Info),
            Err(err) => self.push_log(err, Tone::Error),
        }
    }

    fn draw(&mut self, ui: &mut egui::Ui) {
        ui.set_width(ui.available_width());

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Gilla Dumper")
                        .size(28.0)
                        .strong()
                        .color(TEXT),
                );
                ui.label(
                    RichText::new("Automatic Gilla puller and dumper for Meta Quest headsets")
                        .size(13.5)
                        .color(MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (label, color, fill) = if self.watching {
                    ("Watching", GREEN, Color32::from_rgb(22, 52, 40))
                } else {
                    ("Stopped", MUTED, CARD_ALT)
                };
                egui::Frame::new()
                    .fill(fill)
                    .corner_radius(egui::CornerRadius::same(20))
                    .inner_margin(egui::Margin::symmetric(12, 6))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("●  {label}"))
                                .size(12.5)
                                .strong()
                                .color(color),
                        );
                    });
            });
        });

        ui.add_space(14.0);

        card(ui, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(18.0), egui::Sense::hover());
                ui.painter()
                    .circle_filled(rect.center(), 6.0, self.status_tone.color());
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("STATUS").size(10.5).strong().color(MUTED));
                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        if self.busy {
                            ui.add(egui::Spinner::new().size(16.0).color(ACCENT));
                        }
                        ui.add(
                            egui::Label::new(
                                RichText::new(&self.status_text).size(15.5).color(TEXT),
                            )
                            .wrap(),
                        );
                    });
                });
            });
        });

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if self.watching {
                if action_button(ui, "Stop watching", CARD_ALT, TEXT, true) {
                    self.watch_enabled.store(false, Ordering::SeqCst);
                    let _ = self.worker_tx.send(WorkerMsg::Wake);
                    self.watching = false;
                    self.status_tone = Tone::Info;
                    if self.busy {
                        self.status_text = "Stopping after the current check...".to_string();
                    } else {
                        self.status_text = "Watch stopped.".to_string();
                    }
                    self.push_log("Watch stopped.".to_string(), Tone::Info);
                }
            } else if action_button(ui, "Start watching", ACCENT, Color32::WHITE, true) {
                if self.apply_settings() {
                    self.watch_enabled.store(true, Ordering::SeqCst);
                    let _ = self.worker_tx.send(WorkerMsg::CheckNow);
                    self.watching = true;
                    self.busy = true;
                    self.status_text = "Starting watch...".to_string();
                    self.status_tone = Tone::Info;
                    self.push_log("Watch started.".to_string(), Tone::Info);
                }
            }
            ui.add_space(6.0);
            if action_button(ui, "Check now", CARD_ALT, TEXT, !self.busy) {
                if self.apply_settings() {
                    let _ = self.worker_tx.send(WorkerMsg::CheckNow);
                    self.busy = true;
                    self.status_text = "Checking the headset now...".to_string();
                    self.status_tone = Tone::Info;
                    self.push_log("Manual check requested.".to_string(), Tone::Info);
                }
            }
            ui.add_space(6.0);
            if action_button(ui, "Open output folder", Color32::TRANSPARENT, TEXT, true) {
                self.open_output_folder();
            }
        });

        ui.add_space(12.0);
        card(ui, |ui| {
            ui.label(RichText::new("Settings").size(16.0).strong().color(TEXT));
            ui.add_space(8.0);
            egui::Grid::new("settings_grid")
                .num_columns(2)
                .spacing([14.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Output folder").size(13.5).color(MUTED));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.out_dir)
                            .desired_width(540.0)
                            .hint_text("/path/to/gilla-dumps"),
                    );
                    if resp.lost_focus() {
                        self.apply_settings();
                    }
                    ui.end_row();

                    ui.label(RichText::new("Check every").size(13.5).color(MUTED));
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            egui::DragValue::new(&mut self.interval)
                                .range(1..=3600)
                                .speed(1.0)
                                .suffix(" seconds"),
                        );
                        if resp.changed() {
                            self.apply_settings();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Headset serial").size(13.5).color(MUTED));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.serial)
                            .desired_width(280.0)
                            .hint_text("Automatic: first Quest headset"),
                    );
                    if resp.lost_focus() {
                        self.apply_settings();
                    }
                    ui.end_row();
                });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let mut decrypt = !self.no_decrypt;
                if ui
                    .checkbox(&mut decrypt, "Decrypt Gilla metadata")
                    .changed()
                {
                    self.no_decrypt = !decrypt;
                    self.apply_settings();
                }
                ui.add_space(16.0);
                if ui
                    .checkbox(&mut self.force, "Force pull and dump on next check")
                    .changed()
                {
                    self.apply_settings();
                }
            });
            if let Some(err) = &self.settings_error {
                ui.add_space(4.0);
                ui.label(RichText::new(err).size(13.0).color(RED));
            }
            ui.add_space(4.0);
            egui::CollapsingHeader::new(RichText::new("Advanced").size(13.0).color(MUTED))
                .default_open(false)
                .show(ui, |ui| {
                    egui::Grid::new("advanced_grid")
                        .num_columns(2)
                        .spacing([14.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("adb path").size(13.5).color(MUTED));
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.adb).desired_width(420.0),
                            );
                            if resp.lost_focus() {
                                self.apply_settings();
                            }
                            ui.end_row();

                            ui.label(RichText::new("Package").size(13.5).color(MUTED));
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.package).desired_width(420.0),
                            );
                            if resp.lost_focus() {
                                self.apply_settings();
                            }
                            ui.end_row();
                        });
                });
        });

        if let Some(latest) = self.latest.clone() {
            ui.add_space(12.0);
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Latest dump").size(16.0).strong().color(TEXT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let button = egui::Button::new(
                            RichText::new("Open report").size(12.5).strong().color(BLUE),
                        )
                        .fill(CARD_ALT)
                        .stroke(Stroke::new(1.0, BORDER))
                        .corner_radius(egui::CornerRadius::same(8));
                        if ui.add(button).clicked() {
                            self.open_report(&latest);
                        }
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "Build {}  ·  version {}",
                        latest.version_code, latest.version_name
                    ))
                    .size(14.0)
                    .color(TEXT),
                );
                let (summary, tone) = if latest.metadata_decrypted {
                    (
                        format!(
                            "Metadata decrypted  ·  {} strings  ·  {} Gilla symbols",
                            format_count(latest.strings),
                            format_count(latest.gilla_symbols)
                        ),
                        Tone::Success,
                    )
                } else if latest.no_decrypt {
                    (
                        "Basic dump: metadata was not decrypted".to_string(),
                        Tone::Info,
                    )
                } else {
                    (
                        "Incomplete dump: decryption failed, retry pending".to_string(),
                        Tone::Warning,
                    )
                };
                ui.label(RichText::new(summary).size(13.0).color(tone.color()));
                ui.label(
                    RichText::new(format!("Dump folder: {}", latest.dump_dir))
                        .monospace()
                        .size(12.0)
                        .color(MUTED),
                );
            });
        }

        ui.add_space(12.0);
        let log_height = (ui.available_height() - 4.0).max(132.0);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Activity").size(16.0).strong().color(TEXT));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let clear = egui::Button::new(RichText::new("Clear").size(12.0).color(MUTED))
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE);
                    if ui.add(clear).clicked() {
                        self.logs.clear();
                    }
                });
            });
            ui.add_space(2.0);
            egui::ScrollArea::vertical()
                .max_height((log_height - 46.0).max(86.0))
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    if self.logs.is_empty() {
                        ui.label(
                            RichText::new("No activity yet.")
                                .size(12.5)
                                .color(MUTED)
                                .italics(),
                        );
                    }
                    for entry in &self.logs {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(
                                RichText::new(&entry.time)
                                    .monospace()
                                    .size(12.0)
                                    .color(MUTED),
                            );
                            ui.label(
                                RichText::new(&entry.text)
                                    .monospace()
                                    .size(12.0)
                                    .color(entry.tone.color()),
                            );
                        });
                    }
                });
        });
    }
}

impl eframe::App for GillaApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.process_events();
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG)
                    .inner_margin(egui::Margin::same(20)),
            )
            .show(ui, |ui| {
                self.draw(ui);
            });
    }
}

impl Drop for GillaApp {
    fn drop(&mut self) {
        self.watch_enabled.store(false, Ordering::SeqCst);
        let _ = self.worker_tx.send(WorkerMsg::Wake);
    }
}

fn worker_loop(
    ctx: egui::Context,
    shared_cfg: Arc<Mutex<Config>>,
    watch_enabled: Arc<AtomicBool>,
    worker_rx: Receiver<WorkerMsg>,
    event_tx: Sender<GuiEvent>,
) {
    let mut pending_check = false;
    let mut reschedule_only = false;
    loop {
        let mut retry_delay = None;
        if !reschedule_only && !watch_enabled.load(Ordering::SeqCst) && !pending_check {
            match worker_rx.recv() {
                Ok(WorkerMsg::Wake) => continue,
                Ok(WorkerMsg::CheckNow) => pending_check = true,
                Ok(WorkerMsg::SettingsChanged) => continue,
                Err(_) => return,
            }
        }

        if !reschedule_only && (watch_enabled.load(Ordering::SeqCst) || pending_check) {
            let (cfg, force_requested) = match shared_cfg.lock() {
                Ok(guard) => (guard.clone(), guard.force),
                Err(_) => return,
            };
            let mut state = State::load(&cfg.out_dir.join("state.json"));
            let log_tx = event_tx.clone();
            let log_ctx = ctx.clone();
            let mut log = move |line: ProgressLine| {
                let ProgressLine { text, kind, stage } = line;
                let tone = match kind {
                    LogKind::Info => Tone::Info,
                    LogKind::Warning => Tone::Warning,
                };
                let _ = log_tx.send(GuiEvent::Log { text, tone, stage });
                log_ctx.request_repaint();
            };
            let mut incomplete = false;
            let outcome = match process_once(&cfg, &mut state, &mut log) {
                Ok((text, dumped)) => {
                    incomplete = text.starts_with("Incomplete dump");
                    if incomplete {
                        retry_delay = Some(INCOMPLETE_RETRY_SECS);
                    }
                    if force_requested {
                        if let Ok(mut guard) = shared_cfg.lock() {
                            guard.force = false;
                        }
                        let _ = event_tx.send(GuiEvent::ForceConsumed);
                        ctx.request_repaint();
                    }
                    let tone = if incomplete {
                        Tone::Warning
                    } else if dumped {
                        Tone::Success
                    } else {
                        Tone::Info
                    };
                    GuiEvent::Outcome { text, tone, dumped }
                }
                Err(err) => {
                    let prefix = if watch_enabled.load(Ordering::SeqCst) {
                        "Waiting"
                    } else {
                        "Check failed"
                    };
                    GuiEvent::Outcome {
                        text: format!("{prefix}: {err}"),
                        tone: Tone::Warning,
                        dumped: false,
                    }
                }
            };
            let _ = event_tx.send(outcome);
            if incomplete {
                let _ = event_tx.send(GuiEvent::Log {
                    text: format!(
                        "Incomplete dump: retrying with the saved APK in {INCOMPLETE_RETRY_SECS} seconds."
                    ),
                    tone: Tone::Warning,
                    stage: None,
                });
            }
            ctx.request_repaint();
            pending_check = false;
        }
        reschedule_only = false;

        if watch_enabled.load(Ordering::SeqCst) {
            let interval = retry_delay.unwrap_or_else(|| {
                shared_cfg
                    .lock()
                    .map(|cfg| cfg.interval.max(1))
                    .unwrap_or(10)
            });
            let deadline = Instant::now() + Duration::from_secs(interval);
            loop {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match worker_rx.recv_timeout(deadline.saturating_duration_since(now)) {
                    Ok(WorkerMsg::Wake) => {
                        if !watch_enabled.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                    Ok(WorkerMsg::CheckNow) => {
                        pending_check = true;
                        break;
                    }
                    Ok(WorkerMsg::SettingsChanged) => {
                        reschedule_only = true;
                        break;
                    }
                    Err(RecvTimeoutError::Timeout) => break,
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        }
    }
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn action_button(
    ui: &mut egui::Ui,
    text: &str,
    fill: Color32,
    text_color: Color32,
    enabled: bool,
) -> bool {
    let button = egui::Button::new(RichText::new(text).size(13.5).strong().color(text_color))
        .fill(fill)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(egui::CornerRadius::same(9))
        .min_size(Vec2::new(0.0, 36.0));
    ui.add_enabled(enabled, button).clicked()
}

fn resolve_path(input: &str) -> PathBuf {
    if input == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    }
    if let Some(rest) = input.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(input)
}

fn latest_record(out_dir: &Path) -> Option<DumpRecord> {
    let state = State::load(&out_dir.join("state.json"));
    state
        .packages
        .values()
        .flat_map(|package| package.dumps.iter())
        .max_by_key(|record| record.dumped_at)
        .cloned()
}

fn format_count(value: usize) -> String {
    let text = value.to_string();
    let mut out = String::with_capacity(text.len() + text.len() / 3);
    for (index, ch) in text.chars().rev().enumerate() {
        if index > 0 && index % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn open_path(path: &Path) -> Result<(), String> {
    let mut command = if cfg!(target_os = "macos") {
        let mut command = Command::new("open");
        command.arg(path);
        command
    } else if cfg!(target_os = "windows") {
        let mut command = Command::new("explorer");
        command.arg(path);
        command
    } else {
        let mut command = Command::new("xdg-open");
        command.arg(path);
        command
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not open {}: {e}", path.display()))
}
