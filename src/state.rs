use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct State {
    #[serde(default = "default_schema")]
    pub schema: u32,
    #[serde(default)]
    pub packages: BTreeMap<String, PackageState>,
}

fn default_schema() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PackageState {
    #[serde(default)]
    pub dumps: Vec<DumpRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DumpRecord {
    pub version_code: u32,
    pub version_name: String,
    pub remote_path: String,
    pub remote_size: u64,
    pub apk_sha256: String,
    pub apk_path: String,
    pub dump_dir: String,
    pub completed: bool,
    pub metadata_decrypted: bool,
    #[serde(default)]
    pub no_decrypt: bool,
    pub strings: usize,
    pub gilla_symbols: usize,
    pub warnings: Vec<String>,
    pub dumped_at: u64,
}

impl State {
    pub fn load(path: &Path) -> State {
        match fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<State>(&text) {
                Ok(mut state) => {
                    state.schema = 1;
                    state
                }
                Err(err) => {
                    eprintln!(
                        "warning: ignoring invalid state file {}: {err}",
                        path.display()
                    );
                    State {
                        schema: 1,
                        packages: BTreeMap::new(),
                    }
                }
            },
            Err(_) => State {
                schema: 1,
                packages: BTreeMap::new(),
            },
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("could not serialize state: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("could not replace {}: {e}", path.display()))?;
        Ok(())
    }

    pub fn current_record<'a>(
        &'a self,
        package: &str,
        version_code: u32,
        version_name: &str,
        remote_size: u64,
        no_decrypt: bool,
        out_dir: &Path,
    ) -> Option<&'a DumpRecord> {
        let pkg = self.packages.get(package)?;
        pkg.dumps.iter().rev().find(|record| {
            record.completed
                && (record.metadata_decrypted || (record.no_decrypt && no_decrypt))
                && record.version_code == version_code
                && record.version_name == version_name
                && record.remote_size == remote_size
                && out_dir.join(&record.apk_path).is_file()
                && out_dir.join(&record.dump_dir).join("report.md").is_file()
        })
    }

    pub fn upsert_record(&mut self, package: &str, record: DumpRecord) {
        let pkg = self.packages.entry(package.to_string()).or_default();
        pkg.dumps.retain(|r| {
            !(r.version_code == record.version_code && r.version_name == record.version_name)
        });
        pkg.dumps.push(record);
    }
}
