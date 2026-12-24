use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const KNOWN_GILLA_CERT_SHA256: &str =
    "87e810c6e92c3f285d3782cad3c64589afbcddb132576a70c62c43fbf60a6158";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GmwHeaderInfo {
    pub magic: String,
    pub version: u16,
    pub flags: u16,
    pub chunk_size: u32,
    pub plaintext_len: u64,
    pub chunks: u32,
    pub version_code: u32,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SectionDesc {
    pub size_off: u32,
    pub offset_off: u32,
    pub adjust: i64,
    pub seed: u64,
    #[serde(default)]
    pub size: u32,
    #[serde(default)]
    pub offset: u32,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InnerProfile {
    #[serde(default)]
    pub loader_rva: String,
    pub header_size: u32,
    pub header_seed: u64,
    #[serde(default)]
    pub sbox_rva: Option<String>,
    #[serde(default)]
    pub sbox_file_offset: u64,
    #[serde(default)]
    pub sbox_valid: Option<bool>,
    #[serde(default)]
    pub sections: Vec<SectionDesc>,
}

pub struct DecryptedSection {
    pub index: usize,
    pub offset: u32,
    pub size: u32,
    pub sha256: String,
    pub data: Vec<u8>,
}

pub struct DecryptedMetadata {
    pub all: Vec<u8>,
    pub header: Vec<u8>,
    pub sections: Vec<DecryptedSection>,
    pub header_sha256: String,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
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

fn u64le(data: &[u8], off: usize) -> Option<u64> {
    if off + 8 > data.len() {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[off..off + 8]);
    Some(u64::from_le_bytes(bytes))
}

fn parse_v2_certificate(value: &[u8]) -> Option<&[u8]> {
    let mut p = 0usize;
    let signers_len = u32le(value, p)? as usize;
    p += 4;
    if signers_len == 0 || p + signers_len > value.len() {
        return None;
    }
    let signer_len = u32le(value, p)? as usize;
    p += 4;
    if p + signer_len > value.len() {
        return None;
    }
    let signed_len = u32le(value, p)? as usize;
    p += 4;
    if p + signed_len > value.len() {
        return None;
    }
    let signed = &value[p..p + signed_len];
    let mut q = 0usize;
    let digests_len = u32le(signed, q)? as usize;
    q = q.checked_add(4 + digests_len)?;
    let certs_len = u32le(signed, q)? as usize;
    q += 4;
    if q.checked_add(certs_len)? > signed.len() {
        return None;
    }
    let cert_len = u32le(signed, q)? as usize;
    q += 4;
    if q.checked_add(cert_len)? > signed.len() {
        return None;
    }
    Some(&signed[q..q + cert_len])
}

/// Parse the APK Signing Block and return the SHA-256 of the first signer
/// certificate from the v2 or v3 block. This reads only the tail of the APK.
pub fn apk_cert_sha256(path: &Path) -> Result<[u8; 32], String> {
    let mut file = File::open(path).map_err(|e| format!("open APK: {e}"))?;
    let len = file.metadata().map_err(|e| format!("stat APK: {e}"))?.len();
    let tail_len = len.min(65536 + 22) as usize;
    if tail_len < 22 {
        return Err("APK too small for EOCD".to_string());
    }
    file.seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|e| format!("seek APK: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("read APK tail: {e}"))?;
    let mut eocd = None;
    if tail_len >= 22 {
        for i in (0..=tail_len - 22).rev() {
            if &tail[i..i + 4] == b"PK\x05\x06" {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or("APK EOCD not found")?;
    let cd_off = u32le(&tail, eocd + 16).ok_or("bad EOCD")? as u64;
    if cd_off < 24 || cd_off > len {
        return Err("invalid central directory offset".to_string());
    }
    file.seek(SeekFrom::Start(cd_off - 24))
        .map_err(|e| format!("seek signing block: {e}"))?;
    let mut trailer = [0u8; 24];
    file.read_exact(&mut trailer)
        .map_err(|e| format!("read signing block trailer: {e}"))?;
    if &trailer[8..24] != b"APK Sig Block 42" {
        return Err("APK Signing Block not found".to_string());
    }
    let block_size = u64le(&trailer, 0).ok_or("bad signing block size")?;
    if block_size < 24 || block_size + 8 > cd_off {
        return Err("invalid APK Signing Block size".to_string());
    }
    let total = (block_size + 8) as usize;
    let start = cd_off - block_size - 8;
    file.seek(SeekFrom::Start(start))
        .map_err(|e| format!("seek signing block body: {e}"))?;
    let mut block = vec![0u8; total];
    file.read_exact(&mut block)
        .map_err(|e| format!("read signing block body: {e}"))?;
    if u64le(&block, 0) != Some(block_size) {
        return Err("APK Signing Block header size mismatch".to_string());
    }
    let mut off = 8usize;
    let end = total.saturating_sub(24);
    while off + 12 <= end {
        let pair_len = u64le(&block, off).ok_or("bad signature pair")? as usize;
        if pair_len < 4 || off + 8 + pair_len > end {
            break;
        }
        let id = u32le(&block, off + 8).unwrap_or(0);
        let value = &block[off + 12..off + 8 + pair_len];
        if id == 0x7109_871a || id == 0xf053_68c0 {
            if let Some(cert) = parse_v2_certificate(value) {
                let mut hasher = Sha256::new();
                hasher.update(cert);
                let digest = hasher.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(&digest);
                return Ok(out);
            }
        }
        off += 8 + pair_len;
    }
    Err("no v2/v3 signer certificate found in APK".to_string())
}

pub fn parse_gmw_header(data: &[u8]) -> Result<(GmwHeaderInfo, Vec<u8>), String> {
    if data.len() < 52 {
        return Err("GMW metadata is too small".to_string());
    }
    if &data[0..4] != b"GMW1" {
        return Err(format!("unexpected GMW magic: {:?}", &data[0..4]));
    }
    let version = u16le(data, 4).unwrap_or(0);
    let flags = u16le(data, 6).unwrap_or(0);
    let chunk_size = u32le(data, 8).unwrap_or(0);
    let plaintext_len = u64le(data, 12).unwrap_or(0);
    let chunks = u32le(data, 20).unwrap_or(0);
    let version_code = u32le(data, 24).unwrap_or(0);
    let salt = data[28..52].to_vec();
    let info = GmwHeaderInfo {
        magic: "GMW1".to_string(),
        version,
        flags,
        chunk_size,
        plaintext_len,
        chunks,
        version_code,
        salt: hex::encode(&salt),
    };
    Ok((info, data[..52].to_vec()))
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    type HmacSha256 = Hmac<Sha256>;
    let mut extract = <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC accepts any key size");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();
    let mut okm = Vec::with_capacity(out_len);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut expand =
            <HmacSha256 as Mac>::new_from_slice(&prk).expect("HMAC accepts any key size");
        expand.update(&previous);
        expand.update(info);
        expand.update(&[counter]);
        previous = expand.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&previous);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(out_len);
    okm
}

pub fn unwrap_gmw(data: &[u8], vm_out: &[u8; 32], cert_hash: &[u8; 32]) -> Result<Vec<u8>, String> {
    let (info, header) = parse_gmw_header(data)?;
    let chunk_size = info.chunk_size as usize;
    let plaintext_len = info.plaintext_len as usize;
    let chunks = info.chunks as usize;
    if chunk_size == 0 || chunks == 0 {
        return Err("GMW header has zero chunk size or chunk count".to_string());
    }
    if chunks.saturating_mul(chunk_size) < plaintext_len {
        return Err("GMW chunk table is smaller than the plaintext length".to_string());
    }
    let salt = &header[28..52];
    let bound = hkdf_sha256(vm_out, cert_hash, b"GillaMetaWrap cert-bind v1", 32);
    let chunk_key = hkdf_sha256(&bound, salt, b"GillaMetaWrap v1", 32);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&chunk_key));
    let mut out = Vec::with_capacity(plaintext_len);
    let mut pos = 52usize;
    for i in 0..chunks {
        let remaining = plaintext_len.saturating_sub(i * chunk_size);
        let clen = remaining.min(chunk_size);
        if pos + clen + 16 > data.len() {
            return Err(format!("GMW data ends inside chunk {i}"));
        }
        let ciphertext = &data[pos..pos + clen + 16];
        pos += clen + 16;
        let mut nonce = [0u8; 12];
        nonce[4..8].copy_from_slice(&(i as u32).to_le_bytes());
        let aad = [header.as_slice(), &(i as u64).to_le_bytes()].concat();
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| format!("GMW chunk {i} failed authentication"))?;
        if plaintext.len() != clen {
            return Err(format!("GMW chunk {i} returned the wrong length"));
        }
        out.extend_from_slice(&plaintext);
    }
    if pos + 16 != data.len() {
        return Err("GMW file has unexpected trailing bytes".to_string());
    }
    let mut nonce = [0u8; 12];
    nonce[4..8].copy_from_slice(&(chunks as u32).to_le_bytes());
    let final_tag = &data[pos..pos + 16];
    let verified = cipher.decrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: final_tag,
            aad: &header,
        },
    );
    if verified.is_err() {
        return Err("GMW header tag failed authentication".to_string());
    }
    if out.len() != plaintext_len {
        return Err("GMW plaintext length mismatch".to_string());
    }
    Ok(out)
}

pub fn decrypt_xor(data: &[u8], seed: u64, sbox: &[u8; 256]) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(data.len());
    for &byte in data {
        let a = x ^ (x << 13);
        let b = a ^ (a >> 7);
        let c = b ^ (b << 17);
        x = c;
        let idx = (((c >> 16) & 0xffff)
            ^ ((c >> 8) & 0xffff_ffff)
            ^ ((c >> 24) & 0xffff_ffff)
            ^ (b & 0xffff_ffff))
            & 0xff;
        out.push(byte ^ sbox[idx as usize]);
    }
    out
}

pub fn decrypt_metadata(
    outer: &[u8],
    profile: &InnerProfile,
    sbox: &[u8; 256],
) -> Result<DecryptedMetadata, String> {
    let header_size = profile.header_size as usize;
    if header_size == 0 || header_size > outer.len() {
        return Err(format!(
            "invalid metadata header size {header_size} for outer size {}",
            outer.len()
        ));
    }
    let header = decrypt_xor(&outer[..header_size], profile.header_seed, sbox);
    let mut all = outer.to_vec();
    all[..header_size].copy_from_slice(&header);

    let mut sections = Vec::new();
    for (idx, desc) in profile.sections.iter().enumerate() {
        let size_off = desc.size_off as usize;
        let offset_off = desc.offset_off as usize;
        if size_off + 4 > header.len() || offset_off + 4 > header.len() {
            return Err(format!(
                "section {} descriptor points outside the decrypted header",
                idx + 1
            ));
        }
        let size = u32le(&header, size_off).ok_or("bad section size field")?;
        let raw_offset = u32le(&header, offset_off).ok_or("bad section offset field")?;
        let offset = (raw_offset as i64 + desc.adjust).rem_euclid(1i64 << 32) as u32;
        let end = offset as usize + size as usize;
        if size == 0 || end > outer.len() {
            return Err(format!(
                "section {} ({offset:#x} + {size:#x}) is outside the outer metadata",
                idx + 1
            ));
        }
        let data = decrypt_xor(&outer[offset as usize..end], desc.seed, sbox);
        all[offset as usize..end].copy_from_slice(&data);
        let section_sha = sha256_hex(&data);
        sections.push(DecryptedSection {
            index: idx + 1,
            offset,
            size,
            sha256: section_sha,
            data,
        });
    }
    Ok(DecryptedMetadata {
        header_sha256: sha256_hex(&header),
        all,
        header,
        sections,
    })
}

pub fn extract_strings(data: &[u8], min_len: usize) -> Vec<String> {
    let mut strings = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut current = Vec::new();
    for &byte in data {
        if (0x20..=0x7e).contains(&byte) {
            current.push(byte);
        } else {
            if current.len() >= min_len {
                let s = String::from_utf8_lossy(&current).into_owned();
                if seen.insert(s.clone()) {
                    strings.push(s);
                }
            }
            current.clear();
        }
    }
    if current.len() >= min_len {
        let s = String::from_utf8_lossy(&current).into_owned();
        if seen.insert(s.clone()) {
            strings.push(s);
        }
    }
    strings
}

pub fn sha256_hex_bytes(data: &[u8]) -> String {
    sha256_hex(data)
}
