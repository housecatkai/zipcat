//! Pure-Rust Microsoft-specification **exFAT** formatter and Read/Write filesystem driver
//! over any `Read + Write + Seek` block stream.
//!
//! Designed for full bidirectional compatibility with Windows `exfat.sys` and official VeraCrypt
//! exFAT containers (supporting both `NoFatChain` contiguous streams and fragmented FAT chains,
//! compressed 65,536-entry Unicode Up-case Tables, and files > `4 GiB`).

use std::io::{Read, Seek, SeekFrom, Write};

use rand::RngCore;
use zipcat_sys::{VfsErr, VfsStat};

use crate::types::{VcError, VcResult};

const EXFAT_OEM_NAME: &[u8; 8] = b"EXFAT   ";
const ATTR_READ_ONLY: u16 = 0x0001;
const ATTR_DIRECTORY: u16 = 0x0010;
const ATTR_ARCHIVE: u16 = 0x0020;

const ENTRY_EOD: u8 = 0x00;
const ENTRY_ALLOC_BITMAP: u8 = 0x81;
const ENTRY_UPCASE_TABLE: u8 = 0x82;
const ENTRY_VOLUME_LABEL: u8 = 0x83;
const ENTRY_FILE: u8 = 0x85;
const ENTRY_STREAM_EXT: u8 = 0xC0;
const ENTRY_FILE_NAME: u8 = 0xC1;

const FLAG_ALLOCATION_POSSIBLE: u8 = 0x01;
const FLAG_NO_FAT_CHAIN: u8 = 0x02;

const FAT_EOC: u32 = 0xFFFF_FFFF;
const FAT_MEDIA: u32 = 0xFFFF_FFF8;

/// Compute the 32-bit exFAT Boot Region checksum over sectors `0..11` (`11 * sector_size` bytes),
/// skipping `VolumeFlags` (`106..=107`) and `PercentInUse` (`112`).
fn compute_boot_checksum(boot_11_sectors: &[u8]) -> u32 {
    let mut sum = 0u32;
    for (idx, &b) in boot_11_sectors.iter().enumerate() {
        if idx == 106 || idx == 107 || idx == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    sum
}

/// Compute the 32-bit exFAT Up-case Table checksum.
fn compute_upcase_checksum(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    for &b in bytes {
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    sum
}

/// Compute the 16-bit exFAT Entry Set checksum across `(1 + secondary_count) * 32` bytes,
/// skipping bytes `2` and `3` (`SetChecksum` field of the `0x85` primary entry).
fn compute_entry_set_checksum(raw_entries: &[u8]) -> u16 {
    let mut sum = 0u16;
    for (idx, &b) in raw_entries.iter().enumerate() {
        if idx == 2 || idx == 3 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u16::from(b));
    }
    sum
}

/// Compute the 16-bit exFAT `NameHash` over the up-cased UTF-16LE code units of a filename.
fn compute_name_hash(name_utf16: &[u16], upcase: &[u16; 65536]) -> u16 {
    let mut hash = 0u16;
    for &ch in name_utf16 {
        let up = upcase[usize::from(ch)];
        for b in up.to_le_bytes() {
            hash = hash.rotate_right(1).wrapping_add(u16::from(b));
        }
    }
    hash
}

/// Build a Microsoft-compliant compressed Unicode BMP Up-case Table (`~5.8 KiB`) that decompresses
/// to **exact `65,536` entries**, alongside the full in-memory `[u16; 65536]` table.
fn build_standard_upcase_table() -> (Vec<u8>, Box<[u16; 65536]>) {
    let mut table = Box::new([0u16; 65536]);
    for cp in 0u32..65536u32 {
        let mapped = char::from_u32(cp)
            .and_then(|c| {
                let mut it = c.to_uppercase();
                let first = it.next()?;
                if it.next().is_none() && (first as u32) <= 0xFFFF {
                    Some(first as u16)
                } else {
                    None
                }
            })
            .unwrap_or(cp as u16);
        table[cp as usize] = mapped;
    }

    let mut words: Vec<u16> = Vec::with_capacity(4096);
    let mut idx = 0usize;
    while idx < 65536 {
        if table[idx] == idx as u16 && idx != 0xFFFF {
            let start = idx;
            while idx < 65536 && table[idx] == idx as u16 {
                idx += 1;
            }
            let run = idx - start;
            if run >= 3 {
                words.push(0xFFFF);
                words.push(run as u16);
            } else {
                for k in start..idx {
                    words.push(table[k]);
                }
            }
        } else {
            words.push(table[idx]);
            idx += 1;
        }
    }

    let mut bytes = Vec::with_capacity(words.len() * 2);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    (bytes, table)
}

/// Decompress an on-disk exFAT Up-case Table into `[u16; 65536]`, falling back to standard BMP rules
/// if an older tool wrote a truncated table.
fn decode_upcase_table(raw: &[u8]) -> Box<[u16; 65536]> {
    let (_, mut table) = build_standard_upcase_table();
    if raw.len() < 2 {
        return table;
    }
    let mut out = Box::new([0u16; 65536]);
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = i as u16;
    }
    let mut pos = 0usize;
    let mut u = 0usize;
    while pos + 2 <= raw.len() && u < 65536 {
        let w = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
        pos += 2;
        if w == 0xFFFF && pos + 2 <= raw.len() {
            let run = usize::from(u16::from_le_bytes([raw[pos], raw[pos + 1]]));
            pos += 2;
            for _ in 0..run {
                if u >= 65536 {
                    break;
                }
                out[u] = u as u16;
                u += 1;
            }
        } else {
            out[u] = w;
            u += 1;
        }
    }
    if u == 65536 {
        out
    } else {
        table.copy_from_slice(&*out);
        table
    }
}

/// Howard Hinnant's exact O(1) proleptic Gregorian `days_from_civil` (days since 1970-01-01).
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d.saturating_sub(1);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + i64::from(doe) - 719_468
}

/// Howard Hinnant's exact O(1) proleptic Gregorian `civil_from_days` (`(year, month, day)`).
pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m, d)
}

fn current_exfat_dos_timestamp() -> u32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_798_761_600);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    let year = (y.clamp(1980, 2107) - 1980) as u32;
    let hour = (sod / 3600).min(23);
    let min = ((sod % 3600) / 60).min(59);
    let sec2 = ((sod % 60) / 2).min(29);
    (year << 25) | (m.clamp(1, 12) << 21) | (d.clamp(1, 31) << 16) | (hour << 11) | (min << 5) | sec2
}

fn exfat_dos_to_filetime(dos: u32) -> u64 {
    let year = 1980 + ((dos >> 25) & 0x7F) as i32;
    let month = ((dos >> 21) & 0x0F).clamp(1, 12);
    let day = ((dos >> 16) & 0x1F).clamp(1, 31);
    let hour = ((dos >> 11) & 0x1F).min(23);
    let min = ((dos >> 5) & 0x3F).min(59);
    let sec = ((dos & 0x1F) * 2).min(59);

    let unix_secs = days_from_civil(year, month, day) * 86_400
        + i64::from(hour) * 3600
        + i64::from(min) * 60
        + i64::from(sec);
    if unix_secs <= 0 {
        0
    } else {
        (unix_secs as u64 + 11_644_473_600) * 10_000_000
    }
}

pub fn filetime_to_iso_string(ft: u64) -> String {
    if ft < 116_444_736_000_000_000 {
        return String::from("—");
    }
    let unix_secs = ((ft / 10_000_000) - 11_644_473_600) as i64;
    let days = unix_secs.div_euclid(86_400);
    let sod = unix_secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{min:02}")
}

/// Format an arbitrary `Read + Write + Seek` stream of `volume_bytes` with a clean Microsoft-spec
/// **exFAT** filesystem.
pub fn format_exfat_volume<S: Read + Write + Seek>(
    stream: &mut S,
    volume_bytes: u64,
    volume_label: &str,
) -> VcResult<()> {
    let sector_shift: u8 = 9; // 512-byte logical sectors
    let sector_size = 1u64 << sector_shift;
    let total_sectors = volume_bytes / sector_size;
    if total_sectors < 256 {
        return Err(VcError::InvalidParameter(
            "Volume is too small for exFAT (minimum 128 KiB data area)".into(),
        ));
    }

    // Choose optimal cluster size:
    //   < 256 MiB => 4 KiB (shift 3)
    //   256 MiB .. 32 GiB => 32 KiB (shift 6)
    //   >= 32 GiB => 128 KiB (shift 8)
    let spc_shift: u8 = if volume_bytes < 256 * 1024 * 1024 {
        3
    } else if volume_bytes < 32 * 1024 * 1024 * 1024 {
        6
    } else {
        8
    };
    let sectors_per_cluster = 1u64 << spc_shift;
    let cluster_size = sector_size * sectors_per_cluster;

    let fat_offset_sectors: u32 = 32; // Sectors 0..12 Main Boot, 12..24 Backup Boot, 24..32 alignment pad
    let remaining_after_fat_start = total_sectors.saturating_sub(u64::from(fat_offset_sectors));
    // Upper bound on clusters so FAT covers `2 + cluster_count` 32-bit entries:
    let approx_clusters = remaining_after_fat_start / sectors_per_cluster;
    let fat_bytes = (approx_clusters + 2) * 4;
    let fat_length_sectors = fat_bytes.div_ceil(sector_size).max(1) as u32;
    let cluster_heap_offset = fat_offset_sectors + fat_length_sectors;
    if u64::from(cluster_heap_offset) + 8 * sectors_per_cluster > total_sectors {
        return Err(VcError::InvalidParameter(
            "Volume data area is too small for exFAT metadata".into(),
        ));
    }
    let cluster_count =
        ((total_sectors - u64::from(cluster_heap_offset)) / sectors_per_cluster) as u32;

    let (upcase_bytes, _) = build_standard_upcase_table();
    let upcase_checksum = compute_upcase_checksum(&upcase_bytes);

    let bitmap_bytes_len = (cluster_count as usize).div_ceil(8);
    let bitmap_clusters = (bitmap_bytes_len as u64).div_ceil(cluster_size).max(1) as u32;
    let upcase_clusters = (upcase_bytes.len() as u64).div_ceil(cluster_size).max(1) as u32;

    let bitmap_first_cluster: u32 = 2;
    let upcase_first_cluster: u32 = bitmap_first_cluster + bitmap_clusters;
    let root_dir_cluster: u32 = upcase_first_cluster + upcase_clusters;
    let used_clusters = bitmap_clusters + upcase_clusters + 1;
    if used_clusters >= cluster_count {
        return Err(VcError::InvalidParameter(
            "Volume has insufficient clusters for exFAT root directory".into(),
        ));
    }

    let serial = rand::rngs::OsRng.next_u32();

    // 1. Build 12-sector Boot Region (`6 KiB`)
    let mut boot_12 = vec![0u8; 12 * sector_size as usize];
    // Sector 0: Main Boot Sector
    boot_12[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    boot_12[3..11].copy_from_slice(EXFAT_OEM_NAME);
    boot_12[64..72].copy_from_slice(&0u64.to_le_bytes()); // PartitionOffset
    boot_12[72..80].copy_from_slice(&total_sectors.to_le_bytes()); // VolumeLength
    boot_12[80..84].copy_from_slice(&fat_offset_sectors.to_le_bytes());
    boot_12[84..88].copy_from_slice(&fat_length_sectors.to_le_bytes());
    boot_12[88..92].copy_from_slice(&cluster_heap_offset.to_le_bytes());
    boot_12[92..96].copy_from_slice(&cluster_count.to_le_bytes());
    boot_12[96..100].copy_from_slice(&root_dir_cluster.to_le_bytes());
    boot_12[100..104].copy_from_slice(&serial.to_le_bytes());
    boot_12[104..106].copy_from_slice(&0x0100u16.to_le_bytes()); // Revision 1.00
    boot_12[106..108].copy_from_slice(&0u16.to_le_bytes()); // VolumeFlags
    boot_12[108] = sector_shift;
    boot_12[109] = spc_shift;
    boot_12[110] = 1; // NumberOfFats
    boot_12[111] = 0x80; // DriveSelect
    boot_12[112] = 0; // PercentInUse
    boot_12[510] = 0x55;
    boot_12[511] = 0xAA;

    // Sectors 1..=8: Extended Boot Sectors (`0xAA550000` in LE = `[0x00, 0x00, 0x55, 0xAA]` at tail)
    for s in 1..=8usize {
        let tail = (s + 1) * (sector_size as usize) - 4;
        boot_12[tail..tail + 4].copy_from_slice(&[0x00, 0x00, 0x55, 0xAA]);
    }
    // Sector 11: Boot Checksum repeated across all 32-bit words
    let boot_csum = compute_boot_checksum(&boot_12[0..11 * sector_size as usize]);
    let csum_bytes = boot_csum.to_le_bytes();
    for chunk in boot_12[11 * sector_size as usize..12 * sector_size as usize]
        .as_chunks_mut::<4>()
        .0
    {
        chunk.copy_from_slice(&csum_bytes);
    }

    // Write Main Boot Region (sectors 0..12), Backup Boot Region (sectors 12..24), and zero pad (24..32)
    stream.seek(SeekFrom::Start(0))?;
    stream.write_all(&boot_12)?;
    stream.write_all(&boot_12)?;
    let pad_sectors = (fat_offset_sectors - 24) as usize;
    if pad_sectors > 0 {
        stream.write_all(&vec![0u8; pad_sectors * sector_size as usize])?;
    }

    // 2. Build & write FAT table
    let mut fat_buf = vec![0u8; fat_length_sectors as usize * sector_size as usize];
    let write_fat = |buf: &mut [u8], idx: u32, val: u32| {
        let off = idx as usize * 4;
        if off + 4 <= buf.len() {
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
    };
    write_fat(&mut fat_buf, 0, FAT_MEDIA);
    write_fat(&mut fat_buf, 1, FAT_EOC);
    for i in 0..bitmap_clusters {
        let c = bitmap_first_cluster + i;
        let next = if i + 1 == bitmap_clusters {
            FAT_EOC
        } else {
            c + 1
        };
        write_fat(&mut fat_buf, c, next);
    }
    for i in 0..upcase_clusters {
        let c = upcase_first_cluster + i;
        let next = if i + 1 == upcase_clusters {
            FAT_EOC
        } else {
            c + 1
        };
        write_fat(&mut fat_buf, c, next);
    }
    write_fat(&mut fat_buf, root_dir_cluster, FAT_EOC);

    stream.seek(SeekFrom::Start(u64::from(fat_offset_sectors) * sector_size))?;
    stream.write_all(&fat_buf)?;

    let cluster_to_offset = |cluster: u32| -> u64 {
        u64::from(cluster_heap_offset) * sector_size
            + u64::from(cluster - 2) * cluster_size
    };

    // 3. Write Allocation Bitmap clusters
    let mut bitmap_disk = vec![0u8; bitmap_clusters as usize * cluster_size as usize];
    for bit in 0..(used_clusters as usize) {
        bitmap_disk[bit / 8] |= 1u8 << (bit % 8);
    }
    stream.seek(SeekFrom::Start(cluster_to_offset(bitmap_first_cluster)))?;
    stream.write_all(&bitmap_disk)?;

    // 4. Write Up-case Table clusters
    let mut upcase_disk = vec![0u8; upcase_clusters as usize * cluster_size as usize];
    upcase_disk[..upcase_bytes.len()].copy_from_slice(&upcase_bytes);
    stream.seek(SeekFrom::Start(cluster_to_offset(upcase_first_cluster)))?;
    stream.write_all(&upcase_disk)?;

    // 5. Write Root Directory cluster (Volume Label `0x83`, Allocation Bitmap `0x81`, Up-case Table `0x82`)
    let mut root_buf = vec![0u8; cluster_size as usize];

    // Entry 0: Volume Label (0x83)
    let label_u16: Vec<u16> = volume_label.encode_utf16().take(11).collect();
    root_buf[0] = ENTRY_VOLUME_LABEL;
    root_buf[1] = label_u16.len() as u8;
    for (i, &ch) in label_u16.iter().enumerate() {
        let off = 2 + i * 2;
        root_buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }

    // Entry 1: Allocation Bitmap (0x81)
    root_buf[32] = ENTRY_ALLOC_BITMAP;
    root_buf[33] = 0; // First bitmap
    root_buf[32 + 20..32 + 24].copy_from_slice(&bitmap_first_cluster.to_le_bytes());
    root_buf[32 + 24..32 + 32].copy_from_slice(&(bitmap_bytes_len as u64).to_le_bytes());

    // Entry 2: Up-case Table (0x82)
    root_buf[64] = ENTRY_UPCASE_TABLE;
    root_buf[64 + 4..64 + 8].copy_from_slice(&upcase_checksum.to_le_bytes());
    root_buf[64 + 20..64 + 24].copy_from_slice(&upcase_first_cluster.to_le_bytes());
    root_buf[64 + 24..64 + 32].copy_from_slice(&(upcase_bytes.len() as u64).to_le_bytes());

    stream.seek(SeekFrom::Start(cluster_to_offset(root_dir_cluster)))?;
    stream.write_all(&root_buf)?;
    stream.flush()?;
    Ok(())
}

/// Parsed record of one file or subdirectory inside an exFAT directory stream.
#[derive(Debug, Clone)]
struct ExFatDirRecord {
    name: String,
    is_dir: bool,
    readonly: bool,
    attributes: u16,
    created_dos: u32,
    modified_dos: u32,
    accessed_dos: u32,
    secondary_flags: u8,
    first_cluster: u32,
    valid_data_len: u64,
    data_len: u64,
    /// Byte offset inside the parent directory stream where the `0x85` entry starts.
    entry_byte_offset: usize,
    /// Total 32-byte slots (`1 + secondary_count`) occupied by this entry set.
    slot_count: usize,
}

impl ExFatDirRecord {
    fn to_stat(&self) -> VfsStat {
        VfsStat {
            is_dir: self.is_dir,
            size: if self.is_dir { 0 } else { self.data_len },
            readonly: self.readonly,
            modified_filetime: exfat_dos_to_filetime(self.modified_dos),
        }
    }
}

type ExFatParentLink = Option<(u32, bool, ExFatDirRecord)>;
type ExFatLookupResult = (
    u32,
    bool,
    ExFatParentLink,
    String,
    Vec<u8>,
    Option<ExFatDirRecord>,
);

/// Mounted pure-Rust Read/Write exFAT filesystem instance over a seekable block stream `S`.
pub struct ExFatVolume<S: Read + Write + Seek> {
    stream: S,
    sector_size: u64,
    cluster_size: u64,
    fat_offset_bytes: u64,
    cluster_heap_offset_bytes: u64,
    cluster_count: u32,
    root_dir_cluster: u32,
    bitmap_first_cluster: u32,
    bitmap_no_fat_chain: bool,
    bitmap: Vec<u8>,
    fat: Vec<u32>,
    upcase: Box<[u16; 65536]>,
    volume_label: String,
    dirty_meta: bool,
}

impl<S: Read + Write + Seek> ExFatVolume<S> {
    /// Open and validate an existing exFAT volume from `stream`.
    pub fn open(mut stream: S) -> VcResult<Self> {
        stream.seek(SeekFrom::Start(0))?;
        let mut boot = [0u8; 512];
        stream.read_exact(&mut boot)?;
        if &boot[3..11] != EXFAT_OEM_NAME
            || boot[510] != 0x55
            || boot[511] != 0xAA
        {
            return Err(VcError::Filesystem("Invalid exFAT boot signature".into()));
        }

        let sector_shift = boot[108];
        let spc_shift = boot[109];
        if !(9..=12).contains(&sector_shift) || sector_shift + spc_shift > 25 {
            return Err(VcError::Filesystem("Unsupported exFAT sector/cluster shift".into()));
        }
        let sector_size = 1u64 << sector_shift;
        let cluster_size = sector_size << spc_shift;

        let fat_offset = u32::from_le_bytes(boot[80..84].try_into().unwrap());
        let fat_length = u32::from_le_bytes(boot[84..88].try_into().unwrap());
        let cluster_heap_offset = u32::from_le_bytes(boot[88..92].try_into().unwrap());
        let cluster_count = u32::from_le_bytes(boot[92..96].try_into().unwrap());
        let root_dir_cluster = u32::from_le_bytes(boot[96..100].try_into().unwrap());

        if cluster_count == 0 || root_dir_cluster < 2 {
            return Err(VcError::Filesystem("Corrupt exFAT cluster geometry".into()));
        }

        let fat_offset_bytes = u64::from(fat_offset) * sector_size;
        let fat_bytes_len = (u64::from(fat_length) * sector_size)
            .min(((cluster_count as u64 + 2) * 4).div_ceil(sector_size) * sector_size)
            as usize;

        let mut raw_fat = vec![0u8; fat_bytes_len];
        stream.seek(SeekFrom::Start(fat_offset_bytes))?;
        stream.read_exact(&mut raw_fat)?;
        let mut fat = Vec::with_capacity(cluster_count as usize + 2);
        for i in 0..(cluster_count as usize + 2) {
            let off = i * 4;
            let val = if off + 4 <= raw_fat.len() {
                u32::from_le_bytes(raw_fat[off..off + 4].try_into().unwrap())
            } else {
                0
            };
            fat.push(val);
        }

        let mut vol = Self {
            stream,
            sector_size,
            cluster_size,
            fat_offset_bytes,
            cluster_heap_offset_bytes: u64::from(cluster_heap_offset) * sector_size,
            cluster_count,
            root_dir_cluster,
            bitmap_first_cluster: 2,
            bitmap_no_fat_chain: false,
            bitmap: vec![0u8; (cluster_count as usize).div_ceil(8)],
            fat,
            upcase: build_standard_upcase_table().1,
            volume_label: String::from("Encrypted Vault"),
            dirty_meta: false,
        };

        // Parse root directory metadata entries (`0x81` Allocation Bitmap, `0x82` Up-case Table, `0x83` Volume Label)
        let root_raw = vol.read_chain_bytes(root_dir_cluster, false, None)?;
        let mut found_bitmap = false;
        for slot in root_raw.as_chunks::<32>().0 {
            match slot[0] {
                ENTRY_EOD => break,
                ENTRY_VOLUME_LABEL => {
                    let count = (slot[1] as usize).min(11);
                    let mut u16s = Vec::with_capacity(count);
                    for i in 0..count {
                        let off = 2 + i * 2;
                        u16s.push(u16::from_le_bytes([slot[off], slot[off + 1]]));
                    }
                    let lbl = String::from_utf16_lossy(&u16s);
                    if !lbl.trim().is_empty() {
                        vol.volume_label = lbl;
                    }
                }
                ENTRY_ALLOC_BITMAP if (slot[1] & 0x01) == 0 => {
                    let first_c = u32::from_le_bytes(slot[20..24].try_into().unwrap());
                    let data_len = u64::from_le_bytes(slot[24..32].try_into().unwrap()) as usize;
                    let no_chain = (slot[1] & FLAG_NO_FAT_CHAIN) != 0;
                    if first_c >= 2 && data_len > 0 {
                        let bm = vol.read_chain_bytes(first_c, no_chain, Some(data_len))?;
                        let need = (cluster_count as usize).div_ceil(8);
                        let copy_len = bm.len().min(need);
                        vol.bitmap = vec![0u8; need];
                        vol.bitmap[..copy_len].copy_from_slice(&bm[..copy_len]);
                        vol.bitmap_first_cluster = first_c;
                        vol.bitmap_no_fat_chain = no_chain;
                        found_bitmap = true;
                    }
                }
                ENTRY_UPCASE_TABLE => {
                    let first_c = u32::from_le_bytes(slot[20..24].try_into().unwrap());
                    let data_len = u64::from_le_bytes(slot[24..32].try_into().unwrap()) as usize;
                    if first_c >= 2
                        && (2..=262_144).contains(&data_len)
                        && let Ok(raw_up) = vol.read_chain_bytes(first_c, false, Some(data_len))
                    {
                        vol.upcase = decode_upcase_table(&raw_up);
                    }
                }
                _ => {}
            }
        }

        if !found_bitmap {
            return Err(VcError::Filesystem(
                "exFAT Allocation Bitmap entry missing from root directory".into(),
            ));
        }

        Ok(vol)
    }

    pub fn into_inner(mut self) -> S {
        let _ = self.flush();
        self.stream
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    fn cluster_offset(&self, cluster: u32) -> u64 {
        self.cluster_heap_offset_bytes + u64::from(cluster - 2) * self.cluster_size
    }

    fn is_cluster_allocated(&self, cluster: u32) -> bool {
        if cluster < 2 || cluster - 2 >= self.cluster_count {
            return true;
        }
        let bit = (cluster - 2) as usize;
        (self.bitmap[bit / 8] & (1u8 << (bit % 8))) != 0
    }

    fn set_cluster_allocated(&mut self, cluster: u32, used: bool) {
        if cluster < 2 || cluster - 2 >= self.cluster_count {
            return;
        }
        let bit = (cluster - 2) as usize;
        if used {
            self.bitmap[bit / 8] |= 1u8 << (bit % 8);
        } else {
            self.bitmap[bit / 8] &= !(1u8 << (bit % 8));
        }
        self.dirty_meta = true;
    }

    /// Resolve the ordered list of clusters belonging to a stream (handling both `NoFatChain`
    /// contiguous streams and standard FAT chains).
    fn resolve_clusters(
        &self,
        first_cluster: u32,
        no_fat_chain: bool,
        byte_len_hint: Option<u64>,
    ) -> VcResult<Vec<u32>> {
        if first_cluster < 2 || byte_len_hint == Some(0) {
            return Ok(Vec::new());
        }
        if first_cluster - 2 >= self.cluster_count {
            return Err(VcError::Filesystem("Cluster index out of range".into()));
        }

        if no_fat_chain {
            let count = byte_len_hint
                .unwrap_or(self.cluster_size)
                .div_ceil(self.cluster_size) as u32;
            let mut out = Vec::with_capacity(count as usize);
            for i in 0..count {
                let c = first_cluster + i;
                if c - 2 >= self.cluster_count {
                    break;
                }
                out.push(c);
            }
            return Ok(out);
        }

        let mut out = Vec::new();
        let mut cur = first_cluster;
        let max_steps = self.cluster_count as usize;
        while cur >= 2 && (cur - 2) < self.cluster_count && out.len() <= max_steps {
            out.push(cur);
            let next = self.fat.get(cur as usize).copied().unwrap_or(FAT_EOC);
            if !(2..0xFFFF_FFF7).contains(&next) {
                break;
            }
            cur = next;
        }
        Ok(out)
    }

    /// Convert a `NoFatChain` contiguous stream into an explicit FAT chain in `self.fat` before
    /// extending or truncating it.
    fn materialize_fat_chain(&mut self, clusters: &[u32]) {
        for (i, &c) in clusters.iter().enumerate() {
            let next = if i + 1 < clusters.len() {
                clusters[i + 1]
            } else {
                FAT_EOC
            };
            if (c as usize) < self.fat.len() {
                self.fat[c as usize] = next;
            }
        }
        if !clusters.is_empty() {
            self.dirty_meta = true;
        }
    }

    fn alloc_one_cluster(&mut self, zero_fill: bool) -> Result<u32, VfsErr> {
        for idx in 0..self.cluster_count {
            let c = 2 + idx;
            if !self.is_cluster_allocated(c) {
                self.set_cluster_allocated(c, true);
                self.fat[c as usize] = FAT_EOC;
                if zero_fill {
                    let zeros = vec![0u8; self.cluster_size as usize];
                    let off = self.cluster_offset(c);
                    self.stream
                        .seek(SeekFrom::Start(off))
                        .map_err(|_| VfsErr::IoError)?;
                    self.stream.write_all(&zeros).map_err(|_| VfsErr::IoError)?;
                }
                return Ok(c);
            }
        }
        Err(VfsErr::DiskFull)
    }

    fn free_cluster_list(&mut self, clusters: &[u32]) {
        for &c in clusters {
            self.set_cluster_allocated(c, false);
            if (c as usize) < self.fat.len() {
                self.fat[c as usize] = 0;
            }
        }
    }

    fn read_chain_bytes(
        &mut self,
        first_cluster: u32,
        no_fat_chain: bool,
        exact_len: Option<usize>,
    ) -> VcResult<Vec<u8>> {
        let clusters =
            self.resolve_clusters(first_cluster, no_fat_chain, exact_len.map(|n| n as u64))?;
        let total_cap = exact_len.unwrap_or(clusters.len() * self.cluster_size as usize);
        let mut out = vec![0u8; total_cap];
        let mut written = 0usize;
        for c in clusters {
            if written >= total_cap {
                break;
            }
            let take = (total_cap - written).min(self.cluster_size as usize);
            let off = self.cluster_offset(c);
            self.stream.seek(SeekFrom::Start(off))?;
            self.stream.read_exact(&mut out[written..written + take])?;
            written += take;
        }
        out.truncate(written);
        Ok(out)
    }

    fn write_chain_bytes(
        &mut self,
        first_cluster: u32,
        no_fat_chain: bool,
        data: &[u8],
    ) -> Result<u32, VfsErr> {
        let needed_clusters = (data.len() as u64).div_ceil(self.cluster_size).max(1) as usize;
        let mut clusters = self
            .resolve_clusters(first_cluster, no_fat_chain, None)
            .map_err(|_| VfsErr::IoError)?;
        if no_fat_chain && !clusters.is_empty() {
            self.materialize_fat_chain(&clusters);
        }

        while clusters.len() < needed_clusters {
            let new_c = self.alloc_one_cluster(false)?;
            if let Some(&prev) = clusters.last() {
                self.fat[prev as usize] = new_c;
            }
            clusters.push(new_c);
        }
        if clusters.len() > needed_clusters {
            let freed = clusters.split_off(needed_clusters);
            self.free_cluster_list(&freed);
            if let Some(&last) = clusters.last() {
                self.fat[last as usize] = FAT_EOC;
            }
        }

        let cs = self.cluster_size as usize;
        for (i, &c) in clusters.iter().enumerate() {
            let start = i * cs;
            let end = (start + cs).min(data.len());
            let off = self.cluster_offset(c);
            self.stream
                .seek(SeekFrom::Start(off))
                .map_err(|_| VfsErr::IoError)?;
            if start < end {
                self.stream
                    .write_all(&data[start..end])
                    .map_err(|_| VfsErr::IoError)?;
            }
            if end - start < cs {
                let pad = vec![0u8; cs - (end - start)];
                self.stream.write_all(&pad).map_err(|_| VfsErr::IoError)?;
            }
        }

        Ok(clusters[0])
    }

    fn flush_metadata(&mut self) -> Result<(), VfsErr> {
        if !self.dirty_meta {
            return Ok(());
        }
        // Flush FAT
        let mut raw_fat = Vec::with_capacity(self.fat.len() * 4);
        for &v in &self.fat {
            raw_fat.extend_from_slice(&v.to_le_bytes());
        }
        let padded_len = (raw_fat.len() as u64).div_ceil(self.sector_size) * self.sector_size;
        raw_fat.resize(padded_len as usize, 0);
        self.stream
            .seek(SeekFrom::Start(self.fat_offset_bytes))
            .map_err(|_| VfsErr::IoError)?;
        self.stream
            .write_all(&raw_fat)
            .map_err(|_| VfsErr::IoError)?;

        // Flush Allocation Bitmap
        let bm_clusters = self
            .resolve_clusters(
                self.bitmap_first_cluster,
                self.bitmap_no_fat_chain,
                Some(self.bitmap.len() as u64),
            )
            .map_err(|_| VfsErr::IoError)?;
        let cs = self.cluster_size as usize;
        for (i, &c) in bm_clusters.iter().enumerate() {
            let start = i * cs;
            if start >= self.bitmap.len() {
                break;
            }
            let end = (start + cs).min(self.bitmap.len());
            let mut blk = vec![0u8; cs];
            blk[..end - start].copy_from_slice(&self.bitmap[start..end]);
            let off = self.cluster_offset(c);
            self.stream
                .seek(SeekFrom::Start(off))
                .map_err(|_| VfsErr::IoError)?;
            self.stream.write_all(&blk).map_err(|_| VfsErr::IoError)?;
        }

        self.dirty_meta = false;
        Ok(())
    }

    fn parse_dir_entries(raw: &[u8]) -> Vec<ExFatDirRecord> {
        let mut out = Vec::new();
        let total_slots = raw.len() / 32;
        let mut idx = 0usize;
        while idx < total_slots {
            let e0 = &raw[idx * 32..(idx + 1) * 32];
            if e0[0] == ENTRY_EOD {
                break;
            }
            if e0[0] != ENTRY_FILE {
                idx += 1;
                continue;
            }
            let sec_count = e0[1] as usize;
            if sec_count < 2 || idx + 1 + sec_count > total_slots {
                idx += 1;
                continue;
            }
            let e1 = &raw[(idx + 1) * 32..(idx + 2) * 32];
            if e1[0] != ENTRY_STREAM_EXT {
                idx += 1;
                continue;
            }

            let attributes = u16::from_le_bytes([e0[4], e0[5]]);
            let created_dos = u32::from_le_bytes(e0[8..12].try_into().unwrap());
            let modified_dos = u32::from_le_bytes(e0[12..16].try_into().unwrap());
            let accessed_dos = u32::from_le_bytes(e0[16..20].try_into().unwrap());

            let secondary_flags = e1[1];
            let name_len = e1[3] as usize;
            let valid_data_len = u64::from_le_bytes(e1[8..16].try_into().unwrap());
            let first_cluster = u32::from_le_bytes(e1[20..24].try_into().unwrap());
            let data_len = u64::from_le_bytes(e1[24..32].try_into().unwrap());

            let mut name_u16 = Vec::with_capacity(name_len);
            for s in 2..=sec_count {
                let en = &raw[(idx + s) * 32..(idx + s + 1) * 32];
                if en[0] != ENTRY_FILE_NAME {
                    break;
                }
                for c_idx in 0..15 {
                    if name_u16.len() >= name_len {
                        break;
                    }
                    let off = 2 + c_idx * 2;
                    name_u16.push(u16::from_le_bytes([en[off], en[off + 1]]));
                }
            }

            out.push(ExFatDirRecord {
                name: String::from_utf16_lossy(&name_u16),
                is_dir: (attributes & ATTR_DIRECTORY) != 0,
                readonly: (attributes & ATTR_READ_ONLY) != 0,
                attributes,
                created_dos,
                modified_dos,
                accessed_dos,
                secondary_flags,
                first_cluster,
                valid_data_len,
                data_len,
                entry_byte_offset: idx * 32,
                slot_count: 1 + sec_count,
            });

            idx += 1 + sec_count;
        }
        out
    }

    fn encode_entry_set(&self, rec: &ExFatDirRecord) -> Vec<u8> {
        let name_u16: Vec<u16> = rec.name.encode_utf16().take(255).collect();
        let name_entries = name_u16.len().div_ceil(15).max(1);
        let secondary_count = 1 + name_entries;
        let mut buf = vec![0u8; (1 + secondary_count) * 32];

        // Primary 0x85
        buf[0] = ENTRY_FILE;
        buf[1] = secondary_count as u8;
        buf[4..6].copy_from_slice(&rec.attributes.to_le_bytes());
        buf[8..12].copy_from_slice(&rec.created_dos.to_le_bytes());
        buf[12..16].copy_from_slice(&rec.modified_dos.to_le_bytes());
        buf[16..20].copy_from_slice(&rec.accessed_dos.to_le_bytes());

        // Stream Extension 0xC0
        buf[32] = ENTRY_STREAM_EXT;
        buf[33] = rec.secondary_flags | FLAG_ALLOCATION_POSSIBLE;
        buf[35] = name_u16.len() as u8;
        let name_hash = compute_name_hash(&name_u16, &self.upcase);
        buf[36..38].copy_from_slice(&name_hash.to_le_bytes());
        buf[40..48].copy_from_slice(&rec.valid_data_len.to_le_bytes());
        buf[52..56].copy_from_slice(&rec.first_cluster.to_le_bytes());
        buf[56..64].copy_from_slice(&rec.data_len.to_le_bytes());

        // File Name 0xC1 entries
        for n in 0..name_entries {
            let base = (2 + n) * 32;
            buf[base] = ENTRY_FILE_NAME;
            buf[base + 1] = 0;
            for k in 0..15 {
                let char_idx = n * 15 + k;
                if char_idx < name_u16.len() {
                    let off = base + 2 + k * 2;
                    buf[off..off + 2].copy_from_slice(&name_u16[char_idx].to_le_bytes());
                }
            }
        }

        let set_csum = compute_entry_set_checksum(&buf);
        buf[2..4].copy_from_slice(&set_csum.to_le_bytes());
        buf
    }

    fn split_components(path: &str) -> Vec<&str> {
        path.split(['/', '\\'])
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect()
    }

    /// Resolve a directory path to `(dir_first_cluster, dir_no_fat_chain, parent_link)`.
    fn resolve_dir_location(
        &mut self,
        dir_path: &str,
    ) -> Result<(u32, bool, ExFatParentLink), VfsErr> {
        let comps = Self::split_components(dir_path);
        let mut cur_cluster = self.root_dir_cluster;
        let mut cur_no_chain = false;
        let mut parent_info = None;

        for seg in comps {
            let raw = self
                .read_chain_bytes(cur_cluster, cur_no_chain, None)
                .map_err(|_| VfsErr::IoError)?;
            let entries = Self::parse_dir_entries(&raw);
            let found = entries
                .into_iter()
                .find(|e| e.name.eq_ignore_ascii_case(seg))
                .ok_or(VfsErr::NotFound)?;
            if !found.is_dir {
                return Err(VfsErr::NotADirectory);
            }
            parent_info = Some((cur_cluster, cur_no_chain, found.clone()));
            cur_cluster = found.first_cluster;
            cur_no_chain = (found.secondary_flags & FLAG_NO_FAT_CHAIN) != 0;
        }

        Ok((cur_cluster, cur_no_chain, parent_info))
    }

    /// Resolve any non-root path into `(parent_dir_cluster, parent_no_fat_chain, parent_meta_updater, child_name, dir_raw, existing)`.
    fn lookup_parent_and_entry(&mut self, path: &str) -> Result<ExFatLookupResult, VfsErr> {
        let comps = Self::split_components(path);
        if comps.is_empty() {
            return Err(VfsErr::AccessDenied);
        }
        let child_name = comps[comps.len() - 1].to_owned();
        let parent_path = comps[..comps.len() - 1].join("/");
        let (dir_cluster, dir_no_chain, dir_self) = self.resolve_dir_location(&parent_path)?;
        let dir_raw = self
            .read_chain_bytes(dir_cluster, dir_no_chain, None)
            .map_err(|_| VfsErr::IoError)?;
        let existing = Self::parse_dir_entries(&dir_raw)
            .into_iter()
            .find(|e| e.name.eq_ignore_ascii_case(&child_name));
        Ok((
            dir_cluster,
            dir_no_chain,
            dir_self,
            child_name,
            dir_raw,
            existing,
        ))
    }

    fn persist_dir_stream(
        &mut self,
        dir_cluster: u32,
        dir_no_chain: bool,
        dir_self: Option<(u32, bool, ExFatDirRecord)>,
        dir_raw: &[u8],
    ) -> Result<(), VfsErr> {
        let new_first = self.write_chain_bytes(dir_cluster, dir_no_chain, dir_raw)?;
        if let Some((gp_cluster, gp_no_chain, mut dir_rec)) = dir_self {
            let new_byte_len =
                (dir_raw.len() as u64).div_ceil(self.cluster_size) * self.cluster_size;
            if dir_rec.first_cluster != new_first
                || dir_rec.data_len != new_byte_len
                || (dir_rec.secondary_flags & FLAG_NO_FAT_CHAIN) != 0
            {
                dir_rec.first_cluster = new_first;
                dir_rec.data_len = new_byte_len;
                dir_rec.valid_data_len = new_byte_len;
                dir_rec.secondary_flags = FLAG_ALLOCATION_POSSIBLE; // Now explicit FAT chain
                let mut gp_raw = self
                    .read_chain_bytes(gp_cluster, gp_no_chain, None)
                    .map_err(|_| VfsErr::IoError)?;
                let encoded = self.encode_entry_set(&dir_rec);
                if dir_rec.entry_byte_offset + encoded.len() <= gp_raw.len() {
                    gp_raw[dir_rec.entry_byte_offset..dir_rec.entry_byte_offset + encoded.len()]
                        .copy_from_slice(&encoded);
                    self.write_chain_bytes(gp_cluster, gp_no_chain, &gp_raw)?;
                }
            }
        }
        self.flush_metadata()
    }

    fn insert_entry_into_dir(
        &mut self,
        dir_cluster: u32,
        dir_no_chain: bool,
        dir_self: Option<(u32, bool, ExFatDirRecord)>,
        mut dir_raw: Vec<u8>,
        rec: &ExFatDirRecord,
    ) -> Result<(), VfsErr> {
        let encoded = self.encode_entry_set(rec);
        let needed_slots = encoded.len() / 32;
        let total_slots = dir_raw.len() / 32;

        // Find `needed_slots` contiguous unused (`0x00` or `< 0x80`) 32-byte slots
        let mut run_start = None;
        let mut run_len = 0usize;
        let mut hit_eod = None;
        for s in 0..total_slots {
            let tag = dir_raw[s * 32];
            if tag == ENTRY_EOD {
                hit_eod = Some(s);
                if run_start.is_none() {
                    run_start = Some(s);
                }
                run_len = total_slots - run_start.unwrap();
                break;
            } else if (tag & 0x80) == 0 {
                if run_start.is_none() {
                    run_start = Some(s);
                    run_len = 1;
                } else {
                    run_len += 1;
                }
                if run_len >= needed_slots {
                    break;
                }
            } else {
                run_start = None;
                run_len = 0;
            }
        }

        let target_slot = if let Some(start) = run_start
            && run_len >= needed_slots
        {
            start
        } else {
            let start = hit_eod.unwrap_or(total_slots);
            let new_len = ((start + needed_slots + 1) * 32)
                .div_ceil(self.cluster_size as usize)
                * self.cluster_size as usize;
            dir_raw.resize(new_len, 0);
            start
        };

        let byte_off = target_slot * 32;
        dir_raw[byte_off..byte_off + encoded.len()].copy_from_slice(&encoded);
        self.persist_dir_stream(dir_cluster, dir_no_chain, dir_self, &dir_raw)
    }

    pub fn volume_info(&self) -> (u64, u64, String) {
        let total_bytes = u64::from(self.cluster_count) * self.cluster_size;
        let mut used_clusters = 0u64;
        for c in 2..(2 + self.cluster_count) {
            if self.is_cluster_allocated(c) {
                used_clusters += 1;
            }
        }
        let free_bytes = total_bytes.saturating_sub(used_clusters * self.cluster_size);
        (total_bytes, free_bytes, self.volume_label.clone())
    }

    pub fn stat(&mut self, path: &str) -> Result<VfsStat, VfsErr> {
        let comps = Self::split_components(path);
        if comps.is_empty() {
            return Ok(VfsStat {
                is_dir: true,
                size: 0,
                readonly: false,
                modified_filetime: 0,
            });
        }
        let (_, _, _, _, _, existing) = self.lookup_parent_and_entry(path)?;
        existing.map(|e| e.to_stat()).ok_or(VfsErr::NotFound)
    }

    pub fn list_dir(&mut self, dir_path: &str) -> Result<Vec<(String, VfsStat)>, VfsErr> {
        let (dir_cluster, dir_no_chain, _) = self.resolve_dir_location(dir_path)?;
        let raw = self
            .read_chain_bytes(dir_cluster, dir_no_chain, None)
            .map_err(|_| VfsErr::IoError)?;
        let entries = Self::parse_dir_entries(&raw);
        Ok(entries
            .into_iter()
            .map(|e| {
                let st = e.to_stat();
                (e.name, st)
            })
            .collect())
    }

    pub fn read_at(&mut self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsErr> {
        let (_, _, _, _, _, existing) = self.lookup_parent_and_entry(path)?;
        let rec = existing.ok_or(VfsErr::NotFound)?;
        if rec.is_dir {
            return Err(VfsErr::IsADirectory);
        }
        let effective_len = rec.valid_data_len.min(rec.data_len);
        if offset >= rec.data_len || buf.is_empty() {
            return Ok(0);
        }
        let to_read = ((rec.data_len - offset) as usize).min(buf.len());
        if rec.first_cluster < 2 {
            buf[..to_read].fill(0);
            return Ok(to_read);
        }

        let no_chain = (rec.secondary_flags & FLAG_NO_FAT_CHAIN) != 0;
        let clusters = self
            .resolve_clusters(rec.first_cluster, no_chain, Some(rec.data_len))
            .map_err(|_| VfsErr::IoError)?;

        let cs = self.cluster_size;
        let mut done = 0usize;
        while done < to_read {
            let file_pos = offset + done as u64;
            if file_pos >= effective_len {
                buf[done..to_read].fill(0);
                done = to_read;
                break;
            }
            let c_idx = (file_pos / cs) as usize;
            let in_c = (file_pos % cs) as usize;
            let avail_in_c = (cs as usize - in_c)
                .min((effective_len - file_pos) as usize)
                .min(to_read - done);
            let Some(&cluster) = clusters.get(c_idx) else {
                buf[done..to_read].fill(0);
                done = to_read;
                break;
            };
            let disk_off = self.cluster_offset(cluster) + in_c as u64;
            self.stream
                .seek(SeekFrom::Start(disk_off))
                .map_err(|_| VfsErr::IoError)?;
            self.stream
                .read_exact(&mut buf[done..done + avail_in_c])
                .map_err(|_| VfsErr::IoError)?;
            done += avail_in_c;
        }
        Ok(done)
    }

    pub fn create(&mut self, path: &str, is_dir: bool) -> Result<VfsStat, VfsErr> {
        let (dir_cluster, dir_no_chain, dir_self, child_name, dir_raw, existing) =
            self.lookup_parent_and_entry(path)?;
        if existing.is_some() {
            return Err(VfsErr::AlreadyExists);
        }

        let now = current_exfat_dos_timestamp();
        let (first_cluster, data_len, attributes) = if is_dir {
            let c = self.alloc_one_cluster(true)?;
            (c, self.cluster_size, ATTR_DIRECTORY)
        } else {
            (0, 0, ATTR_ARCHIVE)
        };

        let rec = ExFatDirRecord {
            name: child_name,
            is_dir,
            readonly: false,
            attributes,
            created_dos: now,
            modified_dos: now,
            accessed_dos: now,
            secondary_flags: FLAG_ALLOCATION_POSSIBLE,
            first_cluster,
            valid_data_len: data_len,
            data_len,
            entry_byte_offset: 0,
            slot_count: 0,
        };
        let stat = rec.to_stat();
        self.insert_entry_into_dir(dir_cluster, dir_no_chain, dir_self, dir_raw, &rec)?;
        Ok(stat)
    }

    pub fn truncate(&mut self, path: &str, new_size: u64) -> Result<VfsStat, VfsErr> {
        let (dir_cluster, dir_no_chain, _dir_self, _child_name, mut dir_raw, existing) =
            self.lookup_parent_and_entry(path)?;
        let mut rec = existing.ok_or(VfsErr::NotFound)?;
        if rec.is_dir {
            return Err(VfsErr::IsADirectory);
        }

        let no_chain = (rec.secondary_flags & FLAG_NO_FAT_CHAIN) != 0;
        let mut clusters = self
            .resolve_clusters(rec.first_cluster, no_chain, Some(rec.data_len))
            .map_err(|_| VfsErr::IoError)?;
        if no_chain && !clusters.is_empty() {
            self.materialize_fat_chain(&clusters);
        }

        let needed_clusters = if new_size == 0 {
            0
        } else {
            new_size.div_ceil(self.cluster_size) as usize
        };

        while clusters.len() < needed_clusters {
            let c = self.alloc_one_cluster(true)?;
            if let Some(&prev) = clusters.last() {
                self.fat[prev as usize] = c;
            }
            clusters.push(c);
        }
        if clusters.len() > needed_clusters {
            let freed = clusters.split_off(needed_clusters);
            self.free_cluster_list(&freed);
            if let Some(&last) = clusters.last() {
                self.fat[last as usize] = FAT_EOC;
            }
        }

        rec.first_cluster = clusters.first().copied().unwrap_or(0);
        rec.secondary_flags = FLAG_ALLOCATION_POSSIBLE;
        rec.data_len = new_size;
        rec.valid_data_len = new_size;
        rec.modified_dos = current_exfat_dos_timestamp();

        let encoded = self.encode_entry_set(&rec);
        dir_raw[rec.entry_byte_offset..rec.entry_byte_offset + encoded.len()]
            .copy_from_slice(&encoded);
        self.write_chain_bytes(dir_cluster, dir_no_chain, &dir_raw)?;
        self.flush_metadata()?;
        Ok(rec.to_stat())
    }

    pub fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        write_to_eof: bool,
        constrained: bool,
    ) -> Result<(usize, VfsStat), VfsErr> {
        let (dir_cluster, dir_no_chain, _dir_self, _child_name, mut dir_raw, existing) =
            self.lookup_parent_and_entry(path)?;
        let mut rec = existing.ok_or(VfsErr::NotFound)?;
        if rec.is_dir {
            return Err(VfsErr::IsADirectory);
        }

        let actual_offset = if write_to_eof { rec.data_len } else { offset };
        if constrained && actual_offset >= rec.data_len {
            return Ok((0, rec.to_stat()));
        }
        let write_len = if constrained {
            data.len().min((rec.data_len - actual_offset) as usize)
        } else {
            data.len()
        };
        if write_len == 0 {
            return Ok((0, rec.to_stat()));
        }

        let end_pos = actual_offset + write_len as u64;
        let no_chain = (rec.secondary_flags & FLAG_NO_FAT_CHAIN) != 0;
        let mut clusters = self
            .resolve_clusters(rec.first_cluster, no_chain, Some(rec.data_len))
            .map_err(|_| VfsErr::IoError)?;
        if no_chain && !clusters.is_empty() {
            self.materialize_fat_chain(&clusters);
        }

        let needed_clusters = end_pos.div_ceil(self.cluster_size) as usize;
        while clusters.len() < needed_clusters {
            let zero_it = actual_offset > rec.valid_data_len;
            let c = self.alloc_one_cluster(zero_it)?;
            if let Some(&prev) = clusters.last() {
                self.fat[prev as usize] = c;
            }
            clusters.push(c);
        }

        // Zero any gap between `valid_data_len` and `actual_offset`
        let cs = self.cluster_size;
        if actual_offset > rec.valid_data_len {
            let mut gap_pos = rec.valid_data_len;
            while gap_pos < actual_offset {
                let c_idx = (gap_pos / cs) as usize;
                let in_c = (gap_pos % cs) as usize;
                let zlen = (cs as usize - in_c).min((actual_offset - gap_pos) as usize);
                let disk_off = self.cluster_offset(clusters[c_idx]) + in_c as u64;
                self.stream
                    .seek(SeekFrom::Start(disk_off))
                    .map_err(|_| VfsErr::IoError)?;
                self.stream
                    .write_all(&vec![0u8; zlen])
                    .map_err(|_| VfsErr::IoError)?;
                gap_pos += zlen as u64;
            }
        }

        // Write payload across clusters
        let mut done = 0usize;
        while done < write_len {
            let pos = actual_offset + done as u64;
            let c_idx = (pos / cs) as usize;
            let in_c = (pos % cs) as usize;
            let chunk = (cs as usize - in_c).min(write_len - done);
            let disk_off = self.cluster_offset(clusters[c_idx]) + in_c as u64;
            self.stream
                .seek(SeekFrom::Start(disk_off))
                .map_err(|_| VfsErr::IoError)?;
            self.stream
                .write_all(&data[done..done + chunk])
                .map_err(|_| VfsErr::IoError)?;
            done += chunk;
        }

        rec.first_cluster = clusters.first().copied().unwrap_or(0);
        rec.secondary_flags = FLAG_ALLOCATION_POSSIBLE;
        if end_pos > rec.data_len {
            rec.data_len = end_pos;
        }
        if end_pos > rec.valid_data_len {
            rec.valid_data_len = end_pos;
        }
        rec.modified_dos = current_exfat_dos_timestamp();

        let encoded = self.encode_entry_set(&rec);
        dir_raw[rec.entry_byte_offset..rec.entry_byte_offset + encoded.len()]
            .copy_from_slice(&encoded);
        self.write_chain_bytes(dir_cluster, dir_no_chain, &dir_raw)?;
        self.flush_metadata()?;
        Ok((write_len, rec.to_stat()))
    }

    pub fn remove(&mut self, path: &str, expect_dir: bool) -> Result<(), VfsErr> {
        let (dir_cluster, dir_no_chain, _dir_self, _child_name, mut dir_raw, existing) =
            self.lookup_parent_and_entry(path)?;
        let rec = existing.ok_or(VfsErr::NotFound)?;
        if expect_dir && !rec.is_dir {
            return Err(VfsErr::NotADirectory);
        }
        if rec.is_dir && rec.first_cluster >= 2 {
            let sub_raw = self
                .read_chain_bytes(
                    rec.first_cluster,
                    (rec.secondary_flags & FLAG_NO_FAT_CHAIN) != 0,
                    None,
                )
                .map_err(|_| VfsErr::IoError)?;
            if !Self::parse_dir_entries(&sub_raw).is_empty() {
                return Err(VfsErr::DirNotEmpty);
            }
        }

        if rec.first_cluster >= 2 {
            let clusters = self
                .resolve_clusters(
                    rec.first_cluster,
                    (rec.secondary_flags & FLAG_NO_FAT_CHAIN) != 0,
                    if rec.is_dir { None } else { Some(rec.data_len) },
                )
                .map_err(|_| VfsErr::IoError)?;
            self.free_cluster_list(&clusters);
        }

        // Clear bit 7 (`InUse`) on every 32-byte entry of the deleted entry set per exFAT spec
        for s in 0..rec.slot_count {
            let tag_off = rec.entry_byte_offset + s * 32;
            if tag_off < dir_raw.len() {
                dir_raw[tag_off] &= 0x7F;
            }
        }
        self.write_chain_bytes(dir_cluster, dir_no_chain, &dir_raw)?;
        self.flush_metadata()
    }

    pub fn rename(
        &mut self,
        old_path: &str,
        new_path: &str,
        replace_if_exists: bool,
    ) -> Result<(), VfsErr> {
        if old_path.eq_ignore_ascii_case(new_path) {
            return Ok(());
        }
        let (_, _, _, _, _, src_opt) = self.lookup_parent_and_entry(old_path)?;
        let mut src_rec = src_opt.ok_or(VfsErr::NotFound)?;

        if let Ok(dst_stat) = self.stat(new_path) {
            if !replace_if_exists || dst_stat.is_dir {
                return Err(VfsErr::AlreadyExists);
            }
            self.remove(new_path, false)?;
        }

        // Clear old directory entry slots WITHOUT freeing data clusters!
        {
            let (old_dir_c, old_no_chain, _, _, mut old_dir_raw, old_again) =
                self.lookup_parent_and_entry(old_path)?;
            let old_rec = old_again.ok_or(VfsErr::NotFound)?;
            for s in 0..old_rec.slot_count {
                let tag_off = old_rec.entry_byte_offset + s * 32;
                if tag_off < old_dir_raw.len() {
                    old_dir_raw[tag_off] &= 0x7F;
                }
            }
            self.write_chain_bytes(old_dir_c, old_no_chain, &old_dir_raw)?;
        }

        // Insert updated entry set into destination parent directory
        let (new_dir_c, new_no_chain, new_dir_self, new_name, new_dir_raw, _) =
            self.lookup_parent_and_entry(new_path)?;
        src_rec.name = new_name;
        src_rec.modified_dos = current_exfat_dos_timestamp();
        self.insert_entry_into_dir(new_dir_c, new_no_chain, new_dir_self, new_dir_raw, &src_rec)
    }

    pub fn flush(&mut self) -> Result<(), VfsErr> {
        self.flush_metadata()?;
        self.stream.flush().map_err(|_| VfsErr::IoError)
    }
}
