use crate::manifest::parse_manifest;
use crate::metadata::{
    self, apk_cert_sha256, decrypt_metadata, extract_strings, parse_gmw_header, sha256_hex_bytes,
    unwrap_gmw, GmwHeaderInfo, InnerProfile, SectionDesc, KNOWN_GILLA_CERT_SHA256,
};
use crate::native::analyze_native;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

#[derive(Debug, Clone)]
pub struct DumpOptions {
    pub no_decrypt: bool,
    pub verbose: bool,
}

#[derive(Debug, Clone)]
pub struct ApkInfo {
    pub package: String,
    pub version_code: u32,
    pub version_name: String,
    pub remote_path: String,
    pub remote_size: u64,
    pub apk_path: PathBuf,
    pub apk_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DumpOutcome {
    pub metadata_decrypted: bool,
    pub strings: usize,
    pub gilla_symbols: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ApkInfoFile {
    package: String,
    version_code: u32,
    version_name: String,
    apk_path: String,
    apk_size: u64,
    apk_sha256: String,
    remote_path: String,
    remote_size: u64,
    zip_entries: usize,
    cert_sha256: String,
    gmw: Option<GmwHeaderInfo>,
    metadata_decrypted: bool,
    metadata_sha256: Option<String>,
    strings: usize,
    gilla_symbols: usize,
    dumped_at: String,
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct MetadataInfo {
    loader_rva: String,
    header_size: u32,
    header_seed: String,
    sbox_file_offset: u64,
    header_sha256: String,
    metadata_sha256: String,
    sections: Vec<SectionDesc>,
    strings: usize,
    gilla_symbols: usize,
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn read_apk_manifest(path: &Path) -> Result<crate::manifest::ManifestInfo, String> {
    let file = File::open(path).map_err(|e| format!("open APK: {e}"))?;
    let mut archive = ZipArchive::new(file).map_err(|e| format!("read APK zip: {e}"))?;
    let mut entry = archive
        .by_name("AndroidManifest.xml")
        .map_err(|e| format!("AndroidManifest.xml not in APK: {e}"))?;
    let mut data = Vec::new();
    entry
        .read_to_end(&mut data)
        .map_err(|e| format!("read AndroidManifest.xml: {e}"))?;
    parse_manifest(&data)
}

fn copy_entry_to_file(
    archive: &mut ZipArchive<File>,
    entry_name: &str,
    dest: &Path,
) -> Result<u64, String> {
    let mut entry = archive
        .by_name(entry_name)
        .map_err(|e| format!("{entry_name} not in APK: {e}"))?;
    let mut out = File::create(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    let size = io::copy(&mut entry, &mut out).map_err(|e| format!("extract {entry_name}: {e}"))?;
    Ok(size)
}

fn find_metadata_entry(archive: &mut ZipArchive<File>) -> Option<String> {
    if archive
        .by_name("assets/bin/Data/Managed/Metadata/global-metadata.dat")
        .is_ok()
    {
        return Some("assets/bin/Data/Managed/Metadata/global-metadata.dat".to_string());
    }
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index(i) {
            if let Ok(name) = entry.name() {
                if name.ends_with("global-metadata.dat") {
                    return Some(name.into_owned());
                }
            }
        }
    }
    None
}

fn read_sbox(libil2cpp_path: &Path, offset: u64) -> Result<[u8; 256], String> {
    let mut file = File::open(libil2cpp_path).map_err(|e| format!("open libil2cpp.so: {e}"))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek S-box: {e}"))?;
    let mut sbox = [0u8; 256];
    file.read_exact(&mut sbox)
        .map_err(|e| format!("read S-box: {e}"))?;
    let mut seen = [false; 256];
    for &byte in &sbox {
        if seen[byte as usize] {
            return Err("S-box is not a 256-byte permutation".to_string());
        }
        seen[byte as usize] = true;
    }
    Ok(sbox)
}

fn write_metadata_outputs(
    metadata_dir: &Path,
    decrypted: &metadata::DecryptedMetadata,
    profile: &InnerProfile,
    strings: &[String],
    gilla_symbols: &[String],
) -> Result<String, String> {
    let sections_dir = metadata_dir.join("sections");
    fs::create_dir_all(&sections_dir).map_err(|e| format!("create sections dir: {e}"))?;
    fs::write(metadata_dir.join("header.bin"), &decrypted.header)
        .map_err(|e| format!("write header.bin: {e}"))?;
    let metadata_sha = sha256_hex_bytes(&decrypted.all);
    fs::write(
        metadata_dir.join("global-metadata.decrypted.dat"),
        &decrypted.all,
    )
    .map_err(|e| format!("write decrypted metadata: {e}"))?;
    let mut section_infos = Vec::new();
    for (desc, section) in profile.sections.iter().zip(decrypted.sections.iter()) {
        let mut info = desc.clone();
        info.size = section.size;
        info.offset = section.offset;
        info.sha256 = section.sha256.clone();
        section_infos.push(info.clone());
        fs::write(
            sections_dir.join(format!("section-{}.bin", section.index)),
            &section.data,
        )
        .map_err(|e| format!("write section {}: {e}", section.index))?;
    }
    let mut strings_file = File::create(metadata_dir.join("strings.txt"))
        .map_err(|e| format!("create strings.txt: {e}"))?;
    for s in strings {
        writeln!(strings_file, "{s}").map_err(|e| format!("write strings.txt: {e}"))?;
    }
    let mut symbols_file = File::create(metadata_dir.join("gilla_symbols.txt"))
        .map_err(|e| format!("create gilla_symbols.txt: {e}"))?;
    for s in gilla_symbols {
        writeln!(symbols_file, "{s}").map_err(|e| format!("write gilla_symbols.txt: {e}"))?;
    }
    let meta_info = MetadataInfo {
        loader_rva: profile.loader_rva.clone(),
        header_size: profile.header_size,
        header_seed: format!("{:#x}", profile.header_seed),
        sbox_file_offset: profile.sbox_file_offset,
        header_sha256: decrypted.header_sha256.clone(),
        metadata_sha256: metadata_sha.clone(),
        sections: section_infos,
        strings: strings.len(),
        gilla_symbols: gilla_symbols.len(),
    };
    let meta_json = serde_json::to_string_pretty(&meta_info)
        .map_err(|e| format!("serialize metadata info: {e}"))?;
    fs::write(metadata_dir.join("metadata-info.json"), meta_json)
        .map_err(|e| format!("write metadata-info.json: {e}"))?;
    Ok(metadata_sha)
}

fn pid_running(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        Path::new("/proc").join(pid.to_string()).exists()
    } else {
        true
    }
}

fn cleanup_stale_staging(package_dir: &Path) {
    let Ok(entries) = fs::read_dir(package_dir) else {
        return;
    };
    let current_pid = std::process::id();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix(".dump-") else {
            continue;
        };
        let Some((version, tail)) = rest.split_once("-staging-") else {
            continue;
        };
        if version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Some((pid_text, stamp)) = tail.split_once('-') else {
            continue;
        };
        if pid_text.is_empty()
            || !pid_text.bytes().all(|byte| byte.is_ascii_digit())
            || stamp.is_empty()
            || !stamp.bytes().all(|byte| byte.is_ascii_digit())
        {
            continue;
        }
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        if pid == current_pid || !pid_running(pid) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

pub fn dump_apk(
    info: &ApkInfo,
    out_dir: &Path,
    options: &DumpOptions,
) -> Result<DumpOutcome, String> {
    let package_dir = out_dir.join(&info.package);
    cleanup_stale_staging(&package_dir);
    let final_dump_dir = package_dir.join(format!("dump-{}", info.version_code));
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dump_dir = package_dir.join(format!(
        ".dump-{}-staging-{}-{stamp}",
        info.version_code,
        std::process::id()
    ));
    if dump_dir.exists() {
        fs::remove_dir_all(&dump_dir)
            .map_err(|e| format!("remove old staging dir {}: {e}", dump_dir.display()))?;
    }
    let metadata_dir = dump_dir.join("metadata");
    fs::create_dir_all(&metadata_dir).map_err(|e| format!("create dump dir: {e}"))?;

    let mut warnings: Vec<String> = Vec::new();
    let apk_size = fs::metadata(&info.apk_path)
        .map_err(|e| format!("stat {}: {e}", info.apk_path.display()))?
        .len();
    let apk_sha = if info.apk_sha256.is_empty() {
        sha256_file(&info.apk_path)?
    } else {
        info.apk_sha256.clone()
    };

    let mut archive = ZipArchive::new(
        File::open(&info.apk_path).map_err(|e| format!("open {}: {e}", info.apk_path.display()))?,
    )
    .map_err(|e| format!("read APK zip: {e}"))?;
    let zip_entries = archive.len();

    let mut files_text = String::new();
    for i in 0..zip_entries {
        let entry = archive
            .by_index(i)
            .map_err(|e| format!("read zip entry {i}: {e}"))?;
        let name = entry
            .name()
            .map(|name| name.into_owned())
            .unwrap_or_else(|_| format!("<entry-{i}>"));
        files_text.push_str(&format!(
            "{:12} {:12} {}\n",
            entry.size(),
            entry.compressed_size(),
            name
        ));
    }
    fs::write(dump_dir.join("files.txt"), files_text)
        .map_err(|e| format!("write files.txt: {e}"))?;

    let mut package = info.package.clone();
    let mut version_code = info.version_code;
    let mut version_name = info.version_name.clone();
    if package.is_empty() || version_code == 0 {
        if let Ok(mut manifest_entry) = archive.by_name("AndroidManifest.xml") {
            let mut manifest_data = Vec::new();
            if manifest_entry.read_to_end(&mut manifest_data).is_ok() {
                if let Ok(manifest) = parse_manifest(&manifest_data) {
                    if package.is_empty() {
                        if let Some(value) = manifest.package {
                            package = value;
                        }
                    }
                    if version_code == 0 {
                        if let Some(value) = manifest.version_code {
                            version_code = value;
                        }
                    }
                    if version_name.is_empty() || version_name == "unknown" {
                        if let Some(value) = manifest.version_name {
                            version_name = value;
                        }
                    }
                }
            }
        }
    }

    let cert_hash = match apk_cert_sha256(&info.apk_path) {
        Ok(hash) => hash,
        Err(err) => {
            warnings.push(format!("could not read APK signer certificate: {err}"));
            let mut fallback = [0u8; 32];
            if hex::decode_to_slice(KNOWN_GILLA_CERT_SHA256, &mut fallback).is_ok() {
                fallback
            } else {
                [0u8; 32]
            }
        }
    };
    let cert_hex = hex::encode(cert_hash);

    let temp_dir = std::env::temp_dir().join(format!(
        "gilla-dumper-native-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(&temp_dir).map_err(|e| format!("create temp dir: {e}"))?;

    let result = (|| -> Result<DumpOutcome, String> {
        let libgmw_path = temp_dir.join("libgmw.so");
        let libil2cpp_path = temp_dir.join("libil2cpp.so");
        let has_gmw = !options.no_decrypt
            && copy_entry_to_file(&mut archive, "lib/arm64-v8a/libgmw.so", &libgmw_path)
                .map_err(|e| {
                    warnings.push(e);
                })
                .is_ok();
        let has_il2cpp = !options.no_decrypt
            && copy_entry_to_file(&mut archive, "lib/arm64-v8a/libil2cpp.so", &libil2cpp_path)
                .map_err(|e| {
                    warnings.push(e);
                })
                .is_ok();

        let metadata_entry = find_metadata_entry(&mut archive);
        let mut wrapped_metadata: Option<Vec<u8>> = None;
        if let Some(entry_name) = metadata_entry {
            match archive.by_name(&entry_name) {
                Ok(mut entry) => {
                    let mut data = Vec::new();
                    entry
                        .read_to_end(&mut data)
                        .map_err(|e| format!("read wrapped metadata: {e}"))?;
                    fs::write(metadata_dir.join("global-metadata.wrapped.dat"), &data)
                        .map_err(|e| format!("write wrapped metadata: {e}"))?;
                    wrapped_metadata = Some(data);
                }
                Err(err) => warnings.push(format!("could not read metadata entry: {err}")),
            }
        } else {
            warnings.push("global-metadata.dat not found in APK".to_string());
        }

        let mut gmw_info: Option<GmwHeaderInfo> = None;
        if let Some(wrapped) = wrapped_metadata.as_deref() {
            match parse_gmw_header(wrapped) {
                Ok((header, _)) => gmw_info = Some(header),
                Err(err) => warnings.push(format!("GMW header: {err}")),
            }
        }

        let libgmw_sha = if has_gmw {
            sha256_file(&libgmw_path).unwrap_or_default()
        } else {
            String::new()
        };
        let libil2cpp_sha = if has_il2cpp {
            sha256_file(&libil2cpp_path).unwrap_or_default()
        } else {
            String::new()
        };
        let native = if !options.no_decrypt && has_gmw && has_il2cpp {
            analyze_native(
                &libgmw_path,
                &libil2cpp_path,
                &cert_hex,
                &libgmw_sha,
                &libil2cpp_sha,
                &mut warnings,
            )
        } else {
            Default::default()
        };

        let mut outer_data: Option<Vec<u8>> = None;
        if let Some(wrapped) = wrapped_metadata.as_deref() {
            if !options.no_decrypt {
                if let Some(vm_out) = native.vm_out {
                    match unwrap_gmw(wrapped, &vm_out, &cert_hash) {
                        Ok(outer) => {
                            fs::write(metadata_dir.join("global-metadata.outer.dat"), &outer)
                                .map_err(|e| format!("write outer metadata: {e}"))?;
                            outer_data = Some(outer);
                        }
                        Err(err) => warnings.push(format!("GMW decrypt failed: {err}")),
                    }
                } else {
                    warnings.push("GMW decrypt skipped: no VM key".to_string());
                }
            }
        }

        let mut metadata_decrypted = false;
        let mut metadata_sha: Option<String> = None;
        let mut strings_count = 0usize;
        let mut gilla_count = 0usize;
        let mut section_count = 0usize;

        if let Some(outer) = outer_data.as_deref() {
            if let Some(profile) = native.inner.as_ref() {
                match read_sbox(&libil2cpp_path, profile.sbox_file_offset) {
                    Ok(sbox) => match decrypt_metadata(outer, profile, &sbox) {
                        Ok(decrypted) => {
                            let mut plain = Vec::new();
                            for section in &decrypted.sections {
                                plain.extend_from_slice(&section.data);
                            }
                            let strings = extract_strings(&plain, 4);
                            let gilla_symbols: Vec<String> = strings
                                .iter()
                                .filter(|s| s.contains("Gilla") || s.contains("gilla"))
                                .cloned()
                                .collect();
                            metadata_sha = Some(write_metadata_outputs(
                                &metadata_dir,
                                &decrypted,
                                profile,
                                &strings,
                                &gilla_symbols,
                            )?);
                            strings_count = strings.len();
                            gilla_count = gilla_symbols.len();
                            section_count = decrypted.sections.len();
                            metadata_decrypted = true;
                            if options.verbose {
                                println!(
                                    "  metadata: {} sections, {} strings, {} Gilla symbols",
                                    decrypted.sections.len(),
                                    strings_count,
                                    gilla_count
                                );
                            }
                        }
                        Err(err) => warnings.push(format!("metadata decrypt failed: {err}")),
                    },
                    Err(err) => warnings.push(format!("S-box read failed: {err}")),
                }
            } else {
                warnings.push("metadata decrypt skipped: no inner loader profile".to_string());
            }
        }

        let now = chrono::Utc::now()
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string();
        let apk_info_file = ApkInfoFile {
            package: package.clone(),
            version_code,
            version_name: version_name.clone(),
            apk_path: info.apk_path.to_string_lossy().to_string(),
            apk_size,
            apk_sha256: apk_sha.clone(),
            remote_path: info.remote_path.clone(),
            remote_size: info.remote_size,
            zip_entries,
            cert_sha256: cert_hex.clone(),
            gmw: gmw_info.clone(),
            metadata_decrypted,
            metadata_sha256: metadata_sha.clone(),
            strings: strings_count,
            gilla_symbols: gilla_count,
            dumped_at: now.clone(),
            warnings: warnings.clone(),
        };
        let info_json = serde_json::to_string_pretty(&apk_info_file)
            .map_err(|e| format!("serialize apk-info.json: {e}"))?;
        fs::write(dump_dir.join("apk-info.json"), info_json)
            .map_err(|e| format!("write apk-info.json: {e}"))?;

        let mut report = String::new();
        report.push_str("# Gilla Dump Report\n\n");
        report.push_str(&format!("- Package: `{}`\n", package));
        report.push_str(&format!("- Version: `{}`\n", version_name));
        report.push_str(&format!("- Version code: `{}`\n", version_code));
        report.push_str(&format!("- Dumped at: `{}`\n", now));
        report.push_str(&format!("- APK: `{}`\n", info.apk_path.display()));
        report.push_str(&format!("- APK size: `{}` bytes\n", apk_size));
        report.push_str(&format!("- APK SHA-256: `{}`\n", apk_sha));
        report.push_str(&format!("- ZIP entries: `{}`\n", zip_entries));
        report.push_str(&format!(
            "- APK signer certificate SHA-256: `{}`\n",
            cert_hex
        ));
        if let Some(gmw) = &gmw_info {
            report.push_str(&format!(
                "- GMW metadata container: `{}` v{}, {} chunks, plaintext `{}` bytes, build `{}`\n",
                gmw.magic, gmw.version, gmw.chunks, gmw.plaintext_len, gmw.version_code
            ));
        }
        report.push_str("\n## Metadata dump\n\n");
        report.push_str(&format!("- Metadata decrypted: `{}`\n", metadata_decrypted));
        if let Some(profile) = native.inner.as_ref() {
            report.push_str(&format!("- Inner loader RVA: `{}`\n", profile.loader_rva));
            report.push_str(&format!(
                "- Inner header: `{}` bytes, seed `{:#x}`\n",
                profile.header_size, profile.header_seed
            ));
            report.push_str(&format!("- Inner sections: `{}`\n", section_count));
        }
        if let Some(sha) = &metadata_sha {
            report.push_str(&format!("- Decrypted metadata SHA-256: `{}`\n", sha));
        }
        report.push_str(&format!("- Strings: `{}`\n", strings_count));
        report.push_str(&format!("- Gilla symbols: `{}`\n", gilla_count));
        report.push_str("\n## Files\n\n");
        report.push_str("- `apk-info.json` - APK and dump metadata\n");
        report.push_str("- `files.txt` - APK ZIP listing\n");
        report.push_str("- `metadata/global-metadata.wrapped.dat` - wrapped metadata from APK\n");
        report.push_str("- `metadata/global-metadata.outer.dat` - GMW1 outer plaintext\n");
        report.push_str(
            "- `metadata/global-metadata.decrypted.dat` - metadata with decrypted sections\n",
        );
        report.push_str("- `metadata/header.bin` - decrypted custom metadata header\n");
        report.push_str("- `metadata/sections/section-*.bin` - decrypted metadata sections\n");
        report.push_str("- `metadata/strings.txt` - printable strings from decrypted sections\n");
        report.push_str("- `metadata/gilla_symbols.txt` - strings containing Gilla\n");
        report.push_str("- `metadata/metadata-info.json` - section table and hashes\n");
        report.push_str("\n## Warnings\n\n");
        if warnings.is_empty() {
            report.push_str("- None\n");
        } else {
            for warning in &warnings {
                report.push_str(&format!("- {}\n", warning));
            }
        }
        fs::write(dump_dir.join("report.md"), report)
            .map_err(|e| format!("write report.md: {e}"))?;

        if final_dump_dir.exists() {
            fs::remove_dir_all(&final_dump_dir)
                .map_err(|e| format!("remove old dump {}: {e}", final_dump_dir.display()))?;
        }
        fs::rename(&dump_dir, &final_dump_dir)
            .map_err(|e| format!("move staging dump to {}: {e}", final_dump_dir.display()))?;

        Ok(DumpOutcome {
            metadata_decrypted,
            strings: strings_count,
            gilla_symbols: gilla_count,
            warnings,
        })
    })();

    let _ = fs::remove_dir_all(&temp_dir);
    if result.is_err() {
        let _ = fs::remove_dir_all(&dump_dir);
    }
    result
}
