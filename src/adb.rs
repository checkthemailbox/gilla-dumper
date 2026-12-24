use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Device {
    pub serial: String,
    pub state: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct PackageInfo {
    pub package: String,
    pub version_code: u32,
    pub version_name: String,
    pub base_path: String,
    pub remote_size: u64,
    pub split_count: usize,
}

fn adb_output(adb: &str, args: &[&str]) -> Result<String, String> {
    let mut child = Command::new(adb)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run {adb}: {e}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "could not capture adb stdout".to_string())?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| "could not capture adb stderr".to_string())?;
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(format!("adb {} timed out after 30s", args.join(" ")));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("could not wait for adb: {e}"));
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr).trim().to_string();
        let out = String::from_utf8_lossy(&stdout).trim().to_string();
        let detail = if !err.is_empty() {
            err
        } else if !out.is_empty() {
            out
        } else {
            status.to_string()
        };
        return Err(format!("adb {} failed: {}", args.join(" "), detail));
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

fn parse_devices(text: &str) -> Vec<Device> {
    let mut devices = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("List of devices") || line.starts_with('*') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else { continue };
        let Some(state) = parts.next() else { continue };
        let state = if state == "no" && line.to_ascii_lowercase().contains("no permissions") {
            "no permissions"
        } else {
            state
        };
        let description = parts.collect::<Vec<_>>().join(" ");
        devices.push(Device {
            serial: serial.to_string(),
            state: state.to_string(),
            description,
        });
    }
    devices
}

fn is_headset(device: &Device) -> bool {
    let text = format!("{} {}", device.serial, device.description).to_ascii_lowercase();
    [
        "quest",
        "oculus",
        "hollywood",
        "panther",
        "seacliff",
        "eureka",
        "monterey",
    ]
    .iter()
    .any(|word| text.contains(word))
}

/// Find a connected Quest/Meta headset.
///
/// `wanted_serial` overrides automatic selection. Automatic selection prefers
/// devices whose description looks like a Quest; if there is only one
/// authorized device, that device is used even if its model string is unknown.
pub fn detect_headset(adb: &str, wanted_serial: Option<&str>) -> Result<Device, String> {
    let text = adb_output(adb, &["devices", "-l"])?;
    let devices = parse_devices(&text);

    if let Some(serial) = wanted_serial {
        let device = devices
            .iter()
            .find(|d| d.serial == serial)
            .ok_or_else(|| format!("device {serial} is not connected"))?;
        if device.state != "device" {
            return Err(format!(
                "device {serial} is {}; unlock the headset and accept USB debugging",
                device.state
            ));
        }
        return Ok(device.clone());
    }

    let authorized: Vec<&Device> = devices.iter().filter(|d| d.state == "device").collect();
    let headsets: Vec<&Device> = authorized
        .iter()
        .copied()
        .filter(|d| is_headset(d))
        .collect();

    if headsets.len() == 1 {
        return Ok(headsets[0].clone());
    }
    if headsets.len() > 1 {
        let list = headsets
            .iter()
            .map(|d| d.serial.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "multiple headsets detected ({list}); choose one with --serial"
        ));
    }
    if let Some(bad) = devices.iter().find(|d| d.state == "unauthorized") {
        return Err(format!(
            "headset {} is unauthorized; accept the USB debugging prompt in the headset",
            bad.serial
        ));
    }
    if authorized.len() == 1 {
        return Ok(authorized[0].clone());
    }
    if authorized.len() > 1 {
        let list = authorized
            .iter()
            .map(|d| d.serial.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "multiple adb devices detected ({list}); choose one with --serial"
        ));
    }
    if let Some(bad) = devices.iter().find(|d| d.state != "device") {
        return Err(format!("device {} is {}", bad.serial, bad.state));
    }
    Err("no headset detected; connect a Quest with USB debugging enabled".to_string())
}

fn line_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(pos) = line.find(key) {
            let rest = line[pos + key.len()..].trim();
            if let Some(first) = rest.split_whitespace().next() {
                if !first.is_empty() {
                    return Some(first.to_string());
                }
            }
        }
    }
    None
}

pub fn query_package(adb: &str, serial: &str, package: &str) -> Result<PackageInfo, String> {
    let dump = adb_output(adb, &["-s", serial, "shell", "dumpsys", "package", package])?;
    if dump.contains("Unable to find package")
        || dump.contains("Unknown package")
        || dump.trim().is_empty()
    {
        return Err(format!("{package} is not installed on the headset"));
    }
    let version_code_text = line_value(&dump, "versionCode=")
        .ok_or_else(|| format!("could not read versionCode for {package}"))?;
    let version_code = version_code_text
        .trim_matches(|c: char| !c.is_ascii_digit())
        .parse::<u32>()
        .map_err(|_| format!("invalid versionCode: {version_code_text}"))?;
    let version_name = line_value(&dump, "versionName=").unwrap_or_else(|| "unknown".to_string());

    let path_text = adb_output(adb, &["-s", serial, "shell", "pm", "path", package])?;
    let paths: Vec<String> = path_text
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("package:").map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .collect();
    let base_path = paths
        .iter()
        .find(|p| p.ends_with("/base.apk"))
        .or_else(|| paths.first())
        .cloned()
        .ok_or_else(|| format!("could not find APK path for {package}"))?;
    let split_count = paths.len().saturating_sub(1);

    let mut remote_size = 0u64;
    let quoted_path = base_path.replace('\'', "'\\''");
    if let Ok(size_text) = adb_output(
        adb,
        &[
            "-s",
            serial,
            "shell",
            &format!("stat -c %s '{quoted_path}'"),
        ],
    ) {
        for line in size_text.lines() {
            let trimmed = line.trim();
            if let Ok(size) = trimmed.parse::<u64>() {
                remote_size = size;
                break;
            }
        }
    }

    Ok(PackageInfo {
        package: package.to_string(),
        version_code,
        version_name,
        base_path,
        remote_size,
        split_count,
    })
}

pub fn pull_file(
    adb: &str,
    serial: &str,
    remote_path: &str,
    local_part: &Path,
) -> Result<(), String> {
    if let Some(parent) = local_part.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
    }
    let _ = std::fs::remove_file(local_part);
    let local_str = local_part.to_string_lossy().to_string();
    let status = Command::new(adb)
        .args(["-s", serial, "pull", remote_path, &local_str])
        .status()
        .map_err(|e| format!("could not run {adb} pull: {e}"))?;
    if !status.success() {
        let _ = std::fs::remove_file(local_part);
        return Err(format!(
            "adb pull failed with exit code {:?}",
            status.code()
        ));
    }
    let meta = std::fs::metadata(local_part).map_err(|e| format!("pulled APK is missing: {e}"))?;
    if meta.len() == 0 {
        let _ = std::fs::remove_file(local_part);
        return Err("adb pull produced an empty file".to_string());
    }
    Ok(())
}
