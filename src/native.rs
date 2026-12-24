use crate::metadata::{InnerProfile, SectionDesc};
use serde::Deserialize;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const HELPER_SCRIPT: &str = include_str!("../helper/inspect_native.py");

#[derive(Debug, Default)]
pub struct NativeAnalysis {
    pub vm_out: Option<[u8; 32]>,
    pub inner: Option<InnerProfile>,
}

#[derive(Debug, Deserialize)]
struct HelperOutput {
    #[serde(default)]
    gmw_vm_out: Option<String>,
    #[serde(default)]
    gmw_error: Option<String>,
    #[serde(default)]
    inner: Option<InnerProfile>,
    #[serde(default)]
    inner_error: Option<String>,
}

fn known_vm_out(sha256: &str) -> Option<[u8; 32]> {
    let hex_key = match sha256 {
        "d7c6438408fe9358e1d391f6c8eb4957f7f50c2f40f06d475d98de4d8c7ea3ce" => {
            "9febc627062c679c3e6a8f26e95e194d83c60eed998177589c28c4429cc6018c"
        }
        "732a9096be1675a3b9a1f63721475f2d6a030c6f72fceee976e0acd3596abc9c" => {
            "6c57c833e5868407a0b933ad209a4e47af0e68258b2418e615a9d351b7e190cd"
        }
        _ => return None,
    };
    let mut out = [0u8; 32];
    if hex::decode_to_slice(hex_key, &mut out).is_ok() {
        Some(out)
    } else {
        None
    }
}

fn known_inner_profile(sha256: &str) -> Option<InnerProfile> {
    match sha256 {
        "39172a528fb89907bfd415687362cff18860aa2f77afb94c33f38eea3efeb5ab" => Some(InnerProfile {
            loader_rva: "0x2fb4d18".to_string(),
            header_size: 0x318,
            header_seed: 0x35e8_4774_8463_0767,
            sbox_rva: Some("0x1921bb3".to_string()),
            sbox_file_offset: 0x1921bb3,
            sbox_valid: Some(true),
            sections: vec![
                SectionDesc {
                    size_off: 0x230,
                    offset_off: 0x22c,
                    adjust: -7292,
                    seed: 0x713d_1c55_0e30_45ff,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x200,
                    offset_off: 0x1fc,
                    adjust: -5532,
                    seed: 0xa0c9_fded_d840_ad64,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x2e4,
                    offset_off: 0x2e0,
                    adjust: 1160,
                    seed: 0xf25e_2452_c734_7797,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x1d0,
                    offset_off: 0x1cc,
                    adjust: 344,
                    seed: 0x021a_65c8_8461_6ea7,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x68,
                    offset_off: 0x64,
                    adjust: 7684,
                    seed: 0x3e08_327d_f2b3_3229,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x2d8,
                    offset_off: 0x2d4,
                    adjust: -3096,
                    seed: 0x43fc_18b8_1e76_d519,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0xec,
                    offset_off: 0xe8,
                    adjust: -1864,
                    seed: 0x8178_bef5_c8f7_d9c3,
                    ..Default::default()
                },
            ],
        }),
        "0aba1e841e79d08b9b9d7095d591bbc72df0e2fdee023c45dfd5133257cd0bb3" => Some(InnerProfile {
            loader_rva: "0x2fc7c3c".to_string(),
            header_size: 0x570,
            header_seed: 0x1461_0601_a8af_eb00,
            sbox_rva: Some("0x192b9a3".to_string()),
            sbox_file_offset: 0x192b9a3,
            sbox_valid: Some(true),
            sections: vec![
                SectionDesc {
                    size_off: 0x48,
                    offset_off: 0x4c,
                    adjust: 3576,
                    seed: 0x466d_69c9_dcaa_c3eb,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x36c,
                    offset_off: 0x370,
                    adjust: -6544,
                    seed: 0x306c_d102_9f72_a101,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0xfc,
                    offset_off: 0x100,
                    adjust: -2828,
                    seed: 0x0ff3_91d7_9de0_76e8,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x414,
                    offset_off: 0x418,
                    adjust: -5636,
                    seed: 0x39a0_6665_8762_6151,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x4ec,
                    offset_off: 0x4f0,
                    adjust: -6384,
                    seed: 0x1aa0_a412_9042_1a48,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0xc,
                    offset_off: 0x10,
                    adjust: 804,
                    seed: 0x0bb8_4576_36cc_54a4,
                    ..Default::default()
                },
                SectionDesc {
                    size_off: 0x18c,
                    offset_off: 0x190,
                    adjust: -3800,
                    seed: 0x949a_7dc0_785a_bedb,
                    ..Default::default()
                },
            ],
        }),
        _ => None,
    }
}

pub fn analyze_native(
    libgmw_path: &std::path::Path,
    libil2cpp_path: &std::path::Path,
    cert_hex: &str,
    libgmw_sha256: &str,
    libil2cpp_sha256: &str,
    warnings: &mut Vec<String>,
) -> NativeAnalysis {
    let mut result = NativeAnalysis::default();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let helper_path = std::env::temp_dir().join(format!(
        "gilla-dumper-inspect-{}-{stamp}.py",
        std::process::id()
    ));
    let python = std::env::var("GILLA_PYTHON").unwrap_or_else(|_| "python3".to_string());
    let helper_output = (|| -> Result<HelperOutput, String> {
        fs::write(&helper_path, HELPER_SCRIPT)
            .map_err(|e| format!("could not write native helper: {e}"))?;
        let output = Command::new(&python)
            .arg(&helper_path)
            .arg(libgmw_path)
            .arg(libil2cpp_path)
            .arg(cert_hex)
            .output()
            .map_err(|e| format!("could not run {python}: {e}"))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(format!("native helper failed: {err}"));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .ok_or("native helper produced no output")?;
        serde_json::from_str::<HelperOutput>(line)
            .map_err(|e| format!("native helper returned invalid JSON: {e}"))
    })();
    let _ = fs::remove_file(&helper_path);

    match helper_output {
        Ok(out) => {
            if let Some(vm_hex) = out.gmw_vm_out.as_deref() {
                let mut key = [0u8; 32];
                if hex::decode_to_slice(vm_hex, &mut key).is_ok() {
                    result.vm_out = Some(key);
                } else {
                    warnings.push("native helper returned an invalid GMW VM key".to_string());
                }
            }
            if let Some(err) = out.gmw_error.as_deref() {
                warnings.push(format!("GMW VM helper: {err}"));
            }
            if let Some(inner) = out.inner {
                result.inner = Some(inner);
            }
            if let Some(err) = out.inner_error.as_deref() {
                warnings.push(format!("inner loader helper: {err}"));
            }
        }
        Err(err) => {
            warnings.push(format!("native helper unavailable: {err}"));
        }
    }

    if result.vm_out.is_none() {
        if let Some(key) = known_vm_out(libgmw_sha256) {
            result.vm_out = Some(key);
            warnings.push("used built-in GMW key for a known libgmw.so".to_string());
        } else {
            warnings.push("could not determine the GMW key for this libgmw.so".to_string());
        }
    }
    if result.inner.is_none() {
        if let Some(profile) = known_inner_profile(libil2cpp_sha256) {
            result.inner = Some(profile);
            warnings.push("used built-in metadata profile for a known libil2cpp.so".to_string());
        } else {
            warnings.push(
                "could not determine the metadata loader profile for this libil2cpp.so".to_string(),
            );
        }
    }
    result
}
