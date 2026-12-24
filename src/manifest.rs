#[derive(Debug, Clone, Default)]
pub struct ManifestInfo {
    pub package: Option<String>,
    pub version_code: Option<u32>,
    pub version_name: Option<String>,
}

fn u16le(data: &[u8], off: usize) -> Option<u16> {
    if off + 2 > data.len() {
        return None;
    }
    Some(u16::from_le_bytes([data[off], data[off + 1]]))
}

fn u32le(data: &[u8], off: usize) -> Option<u32> {
    if off + 4 > data.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

fn decode_string_pool(data: &[u8], chunk_off: usize, chunk_size: usize) -> Option<Vec<String>> {
    let count = u32le(data, chunk_off + 8)? as usize;
    let flags = u32le(data, chunk_off + 16)?;
    let strings_start = u32le(data, chunk_off + 20)? as usize;
    let offsets_start = chunk_off + 28;
    let utf8 = flags & 0x100 != 0;
    let base = chunk_off.checked_add(strings_start)?;
    let end = chunk_off.checked_add(chunk_size)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let rel = u32le(data, offsets_start + i * 4)? as usize;
        let start = base.checked_add(rel)?;
        if start >= end || start >= data.len() {
            return None;
        }
        if utf8 {
            let mut p = start;
            let mut len = *data.get(p)? as usize;
            p += 1;
            if len & 0x80 != 0 {
                len = ((len & 0x7f) << 8) | (*data.get(p)? as usize);
                p += 1;
            }
            let bytes = data.get(p..p.saturating_add(len))?;
            out.push(String::from_utf8_lossy(bytes).into_owned());
        } else {
            let mut p = start;
            let mut len = u16le(data, p)? as usize;
            p += 2;
            if len & 0x8000 != 0 {
                len = ((len & 0x7fff) << 16) | (u16le(data, p)? as usize);
                p += 2;
            }
            let mut units = Vec::with_capacity(len);
            for _ in 0..len {
                units.push(u16le(data, p)?);
                p += 2;
            }
            out.push(String::from_utf16_lossy(&units));
        }
    }
    Some(out)
}

/// Read package name, versionCode and versionName from an Android binary XML
/// AndroidManifest.xml. Only the first `<manifest>` element is needed.
pub fn parse_manifest(data: &[u8]) -> Result<ManifestInfo, String> {
    if data.len() < 8 || u16le(data, 0) != Some(0x0003) {
        return Err("not an Android binary XML manifest".to_string());
    }
    let mut strings: Vec<String> = Vec::new();
    let mut off = u16le(data, 2).unwrap_or(8) as usize;
    while off + 8 <= data.len() {
        let typ = u16le(data, off).ok_or("truncated manifest")?;
        let header_size = u16le(data, off + 2).ok_or("truncated manifest")? as usize;
        let size = u32le(data, off + 4).ok_or("truncated manifest")? as usize;
        if size < 8 || off.checked_add(size).map_or(true, |end| end > data.len()) {
            break;
        }
        match typ {
            0x0001 => {
                if let Some(pool) = decode_string_pool(data, off, size) {
                    strings = pool;
                }
            }
            0x0102 => {
                let attr_ext = off + header_size.max(16);
                let name_idx = u32le(data, attr_ext + 4).ok_or("bad start element")? as usize;
                let attr_start = u16le(data, attr_ext + 8).ok_or("bad attrs")? as usize;
                let attr_size = u16le(data, attr_ext + 10).ok_or("bad attrs")? as usize;
                let attr_count = u16le(data, attr_ext + 12).ok_or("bad attrs")? as usize;
                let element_name = strings.get(name_idx).map(String::as_str).unwrap_or("");
                if element_name == "manifest" {
                    let mut info = ManifestInfo::default();
                    let attrs_off = attr_ext + attr_start;
                    for i in 0..attr_count {
                        let a = attrs_off + i * attr_size.max(20);
                        let attr_name_idx = u32le(data, a + 4).unwrap_or(0xffff_ffff) as usize;
                        let raw_idx = u32le(data, a + 8).unwrap_or(0xffff_ffff) as usize;
                        let data_type = *data.get(a + 15).unwrap_or(&0);
                        let value = u32le(data, a + 16).unwrap_or(0);
                        let attr_name =
                            strings.get(attr_name_idx).map(String::as_str).unwrap_or("");
                        let raw_string = strings.get(raw_idx).cloned().or_else(|| {
                            if data_type == 0x03 {
                                strings.get(value as usize).cloned()
                            } else {
                                None
                            }
                        });
                        match attr_name {
                            "package" => info.package = raw_string,
                            "versionName" => info.version_name = raw_string,
                            "versionCode" => {
                                if data_type == 0x10 || data_type == 0x11 {
                                    info.version_code = Some(value);
                                } else if let Some(text) = raw_string {
                                    if let Ok(v) = text.trim().parse::<u32>() {
                                        info.version_code = Some(v);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    return Ok(info);
                }
            }
            _ => {}
        }
        off += size;
    }
    Err("no <manifest> element found".to_string())
}
