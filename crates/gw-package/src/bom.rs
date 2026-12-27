use std::collections::BTreeMap;

use crate::error::{PackageError, Result};
use crate::tree::{EntryKind, FileTree, split_parent_name};

const BOM_MAGIC: &[u8; 8] = b"BOMStore";
const BOM_HEADER_SIZE: usize = 512;
const BOM_TREE_MAGIC: &[u8; 4] = b"tree";
const BOM_BLOCK_SIZE: u32 = 4096;
const BOM_MAX_NODE_ENTRIES: usize = 256;

const BOM_TYPE_FILE: u8 = 1;
const BOM_TYPE_DIR: u8 = 2;
const BOM_TYPE_SYMLINK: u8 = 3;

const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

/// Summary parsed from a verified Apple BOM (`BOMStore`) file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BomSummary {
    pub path_count: u32,
    pub total_blocks: u32,
    pub variables: Vec<String>,
}

struct BomBuilder {
    blocks: Vec<Vec<u8>>, // index 0 is reserved empty null block
    vars: Vec<(String, u32)>,
}

impl BomBuilder {
    fn new() -> Self {
        Self {
            blocks: vec![Vec::new()],
            vars: Vec::new(),
        }
    }

    fn add_block(&mut self, data: Vec<u8>) -> u32 {
        let idx = self.blocks.len() as u32;
        self.blocks.push(data);
        idx
    }

    fn set_block(&mut self, idx: u32, data: Vec<u8>) {
        self.blocks[idx as usize] = data;
    }

    fn add_var(&mut self, name: &str, block_idx: u32) {
        self.vars.push((name.to_string(), block_idx));
    }

    fn build_empty_tree(&mut self, block_size: u32) -> u32 {
        let mut leaf = vec![0u8; block_size as usize];
        leaf[0..2].copy_from_slice(&1u16.to_be_bytes()); // isLeaf = 1
        let leaf_idx = self.add_block(leaf);
        self.add_tree_header(leaf_idx, 0, block_size)
    }

    fn add_tree_header(&mut self, root_idx: u32, path_count: u32, block_size: u32) -> u32 {
        let mut tree = Vec::with_capacity(21);
        tree.extend_from_slice(BOM_TREE_MAGIC);
        tree.extend_from_slice(&1u32.to_be_bytes()); // version
        tree.extend_from_slice(&root_idx.to_be_bytes()); // child (root node)
        tree.extend_from_slice(&block_size.to_be_bytes());
        tree.extend_from_slice(&path_count.to_be_bytes());
        tree.push(0); // unknown3
        self.add_block(tree)
    }

    fn finish(self) -> Result<Vec<u8>> {
        let mut out = vec![0u8; BOM_HEADER_SIZE];
        let mut pointers: Vec<(u32, u32)> = Vec::with_capacity(self.blocks.len());
        pointers.push((0, 0)); // block 0 is null

        for block in self.blocks.iter().skip(1) {
            let addr = u32::try_from(out.len())
                .map_err(|_| PackageError::unsupported("BOM exceeds 4 GiB 32-bit offset limit"))?;
            let len = u32::try_from(block.len())
                .map_err(|_| PackageError::unsupported("BOM block exceeds 4 GiB limit"))?;
            out.extend_from_slice(block);
            pointers.push((addr, len));
        }

        let vars_offset = u32::try_from(out.len())
            .map_err(|_| PackageError::unsupported("BOM vars offset exceeds 4 GiB"))?;
        out.extend_from_slice(&(self.vars.len() as u32).to_be_bytes());
        for (name, idx) in &self.vars {
            out.extend_from_slice(&idx.to_be_bytes());
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
        let vars_length = (out.len() as u32) - vars_offset;

        let index_offset = u32::try_from(out.len())
            .map_err(|_| PackageError::unsupported("BOM index offset exceeds 4 GiB"))?;
        out.extend_from_slice(&(pointers.len() as u32).to_be_bytes());
        for (addr, len) in &pointers {
            out.extend_from_slice(&addr.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
        }
        // Free list: 0 entries + 2 zeroed placeholder pointers (matches Apple BOMStore layout).
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&[0u8; 16]);
        let index_length = (out.len() as u32) - index_offset;

        // Write 512-byte BOMHeader at offset 0.
        let num_used_blocks = (self.blocks.len() - 1) as u32;
        out[0..8].copy_from_slice(BOM_MAGIC);
        out[8..12].copy_from_slice(&1u32.to_be_bytes()); // version
        out[12..16].copy_from_slice(&num_used_blocks.to_be_bytes());
        out[16..20].copy_from_slice(&index_offset.to_be_bytes());
        out[20..24].copy_from_slice(&index_length.to_be_bytes());
        out[24..28].copy_from_slice(&vars_offset.to_be_bytes());
        out[28..32].copy_from_slice(&vars_length.to_be_bytes());

        Ok(out)
    }
}

/// Build an Apple Bill of Materials (`BOMStore`) for the given [`FileTree`].
pub fn build_bom(tree: &FileTree, timestamp: u64) -> Result<Vec<u8>> {
    tree.validate()?;
    let mut builder = BomBuilder::new();

    // Assign sequential BOM IDs: 1 = root `.`, then every directory/file/symlink in tree.
    let mut path_to_id: BTreeMap<String, u32> = BTreeMap::new();
    path_to_id.insert(String::new(), 1);

    let mut next_id: u32 = 2;
    let mut records: Vec<(u32, String, u32, BomItemKind)> =
        Vec::with_capacity(tree.entries.len() + 1);
    let mut total_file_bytes: u64 = 0;

    // Root `.` record
    records.push((0, ".".to_string(), 1, BomItemKind::Dir(0o755)));

    for entry in &tree.entries {
        let id = next_id;
        next_id = next_id
            .checked_add(1)
            .ok_or_else(|| PackageError::unsupported("BOM entry count overflow"))?;
        path_to_id.insert(entry.path.clone(), id);
    }

    for entry in &tree.entries {
        let (parent, name) = split_parent_name(&entry.path);
        let parent_id = *path_to_id.get(parent).ok_or_else(|| {
            PackageError::invalid_format(
                "BOM",
                format!("missing parent directory '{parent}' for '{}'", entry.path),
            )
        })?;
        let id = path_to_id[&entry.path];
        let kind = match &entry.kind {
            EntryKind::Directory => BomItemKind::Dir(entry.mode & 0o7777),
            EntryKind::File(data) => {
                total_file_bytes += data.len() as u64;
                BomItemKind::File {
                    mode: entry.mode & 0o7777,
                    size: u32::try_from(data.len()).map_err(|_| {
                        PackageError::unsupported(format!(
                            "BOM file exceeds 4 GiB 32-bit size field: {}",
                            entry.path
                        ))
                    })?,
                    cksum: posix_cksum(data),
                }
            }
            EntryKind::Symlink(target) => BomItemKind::Symlink {
                mode: entry.mode & 0o7777,
                target: target.clone(),
                cksum: posix_cksum(target.as_bytes()),
            },
        };
        records.push((parent_id, name.to_string(), id, kind));
    }

    // BOM Paths tree keys must be sorted by (parent_id, name_bytes).
    records.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
    });

    let ts32 = u32::try_from(timestamp).unwrap_or(u32::MAX);
    let mut leaf_pairs: Vec<(u32, u32)> = Vec::with_capacity(records.len()); // (info1_idx, key_idx)

    for (parent_id, name, id, kind) in &records {
        // Key block (BOMFile): parent (u32 BE) + NUL-terminated UTF-8 name.
        let mut key_buf = Vec::with_capacity(4 + name.len() + 1);
        key_buf.extend_from_slice(&parent_id.to_be_bytes());
        key_buf.extend_from_slice(name.as_bytes());
        key_buf.push(0);
        let key_idx = builder.add_block(key_buf);

        // BOMPathInfo2 block.
        let info2_buf = encode_path_info2(kind, ts32);
        let info2_idx = builder.add_block(info2_buf);

        // BOMPathInfo1 block: id (u32 BE) + info2_idx (u32 BE).
        let mut info1_buf = Vec::with_capacity(8);
        info1_buf.extend_from_slice(&id.to_be_bytes());
        info1_buf.extend_from_slice(&info2_idx.to_be_bytes());
        let info1_idx = builder.add_block(info1_buf);

        leaf_pairs.push((info1_idx, key_idx));
    }

    let path_count = leaf_pairs.len() as u32;
    let root_node_idx = build_bom_btree(&mut builder, &leaf_pairs);
    let paths_tree_idx = builder.add_tree_header(root_node_idx, path_count, BOM_BLOCK_SIZE);

    // BomInfo block: version(4) + numberOfPaths(4) + numberOfInfoEntries(4) + 1 entry(16)
    let mut bom_info = Vec::with_capacity(28);
    bom_info.extend_from_slice(&1u32.to_be_bytes()); // version
    bom_info.extend_from_slice(&path_count.to_be_bytes());
    bom_info.extend_from_slice(&1u32.to_be_bytes()); // numberOfInfoEntries
    bom_info.extend_from_slice(&0u32.to_be_bytes()); // unknown0
    bom_info.extend_from_slice(&0u32.to_be_bytes()); // unknown1
    bom_info.extend_from_slice(&(total_file_bytes.min(u64::from(u32::MAX)) as u32).to_be_bytes());
    bom_info.extend_from_slice(&0u32.to_be_bytes()); // unknown3
    let bom_info_idx = builder.add_block(bom_info);

    let hl_index_idx = builder.build_empty_tree(BOM_BLOCK_SIZE);
    let v_tree_idx = builder.build_empty_tree(128);
    let mut v_index = Vec::with_capacity(13);
    v_index.extend_from_slice(&1u32.to_be_bytes()); // version
    v_index.extend_from_slice(&v_tree_idx.to_be_bytes()); // indexToVTree
    v_index.extend_from_slice(&0u32.to_be_bytes());
    v_index.push(0);
    let v_index_idx = builder.add_block(v_index);
    let size64_idx = builder.build_empty_tree(BOM_BLOCK_SIZE);

    builder.add_var("BomInfo", bom_info_idx);
    builder.add_var("Paths", paths_tree_idx);
    builder.add_var("HLIndex", hl_index_idx);
    builder.add_var("VIndex", v_index_idx);
    builder.add_var("Size64", size64_idx);

    builder.finish()
}

/// Strictly parse and verify an Apple BOM (`BOMStore`) file.
pub fn verify_bom(bytes: &[u8]) -> Result<BomSummary> {
    if bytes.len() < BOM_HEADER_SIZE {
        return Err(PackageError::invalid_format(
            "BOM",
            "truncated header (fewer than 512 bytes)",
        ));
    }
    if &bytes[0..8] != BOM_MAGIC {
        return Err(PackageError::invalid_format("BOM", "bad BOMStore magic"));
    }
    let version = read_u32_be(bytes, 8)?;
    if version != 1 {
        return Err(PackageError::unsupported(format!(
            "unsupported BOM version {version}"
        )));
    }
    let total_blocks = read_u32_be(bytes, 12)?;
    let index_offset = read_u32_be(bytes, 16)? as usize;
    let index_length = read_u32_be(bytes, 20)? as usize;
    let vars_offset = read_u32_be(bytes, 24)? as usize;
    let vars_length = read_u32_be(bytes, 28)? as usize;

    let index_end = index_offset
        .checked_add(index_length)
        .ok_or_else(|| PackageError::invalid_format("BOM", "index range overflow"))?;
    let vars_end = vars_offset
        .checked_add(vars_length)
        .ok_or_else(|| PackageError::invalid_format("BOM", "vars range overflow"))?;
    if index_end > bytes.len() || vars_end > bytes.len() {
        return Err(PackageError::invalid_format(
            "BOM",
            "block index or variables table extends past EOF",
        ));
    }

    // Parse block table
    if index_length < 4 {
        return Err(PackageError::invalid_format("BOM", "truncated block table"));
    }
    let ptr_count = read_u32_be(bytes, index_offset)? as usize;
    let table_bytes = 4usize
        .checked_add(
            ptr_count
                .checked_mul(8)
                .ok_or_else(|| PackageError::invalid_format("BOM", "block table size overflow"))?,
        )
        .ok_or_else(|| PackageError::invalid_format("BOM", "block table overflow"))?;
    if table_bytes > index_length {
        return Err(PackageError::invalid_format(
            "BOM",
            "block pointers extend past indexLength",
        ));
    }

    let mut blocks: Vec<(usize, usize)> = Vec::with_capacity(ptr_count);
    for i in 0..ptr_count {
        let off = index_offset + 4 + i * 8;
        let addr = read_u32_be(bytes, off)? as usize;
        let len = read_u32_be(bytes, off + 4)? as usize;
        if addr != 0 || len != 0 {
            let end = addr
                .checked_add(len)
                .ok_or_else(|| PackageError::invalid_format("BOM", "block range overflow"))?;
            if end > bytes.len() {
                return Err(PackageError::invalid_format(
                    "BOM",
                    format!("block {i} extends past EOF"),
                ));
            }
        }
        blocks.push((addr, len));
    }

    // Parse variables table
    if vars_length < 4 {
        return Err(PackageError::invalid_format("BOM", "truncated vars table"));
    }
    let var_count = read_u32_be(bytes, vars_offset)? as usize;
    let mut cur = vars_offset + 4;
    let mut variables = Vec::with_capacity(var_count);
    let mut paths_block_idx = None;

    for _ in 0..var_count {
        if cur + 5 > vars_end {
            return Err(PackageError::invalid_format(
                "BOM",
                "truncated BOMVar entry",
            ));
        }
        let block_idx = read_u32_be(bytes, cur)? as usize;
        let name_len = bytes[cur + 4] as usize;
        cur += 5;
        if cur + name_len > vars_end {
            return Err(PackageError::invalid_format("BOM", "truncated BOMVar name"));
        }
        let name = std::str::from_utf8(&bytes[cur..cur + name_len])
            .map_err(|_| PackageError::invalid_format("BOM", "non-UTF-8 BOMVar name"))?;
        cur += name_len;
        if block_idx == 0 || block_idx >= blocks.len() {
            return Err(PackageError::invalid_format(
                "BOM",
                format!("BOMVar '{name}' references out-of-range block {block_idx}"),
            ));
        }
        if name == "Paths" {
            paths_block_idx = Some(block_idx);
        }
        variables.push(name.to_string());
    }

    let paths_idx = paths_block_idx
        .ok_or_else(|| PackageError::invalid_format("BOM", "missing required 'Paths' variable"))?;
    let (p_addr, p_len) = blocks[paths_idx];
    if p_len < 21 || &bytes[p_addr..p_addr + 4] != BOM_TREE_MAGIC {
        return Err(PackageError::invalid_format(
            "BOM",
            "invalid Paths BOMTree header",
        ));
    }
    let root_idx = read_u32_be(bytes, p_addr + 8)? as usize;
    let path_count = read_u32_be(bytes, p_addr + 16)?;
    if root_idx == 0 || root_idx >= blocks.len() {
        return Err(PackageError::invalid_format(
            "BOM",
            "Paths root node index out of range",
        ));
    }

    // Walk the Paths tree down to leaves, parse every record, and verify path_count & structure.
    let mut raw_entries = Vec::new();
    collect_bom_tree_entries(bytes, &blocks, root_idx, 0, &mut raw_entries)?;
    if raw_entries.len() as u32 != path_count {
        return Err(PackageError::invalid_format(
            "BOM",
            format!(
                "Paths tree count mismatch: header says {path_count}, leaves contain {}",
                raw_entries.len()
            ),
        ));
    }
    let _ = reconstruct_bom_paths(&raw_entries)?;

    Ok(BomSummary {
        path_count,
        total_blocks,
        variables,
    })
}

/// Strictly verify a BOM and check that its recorded paths, entry types, POSIX modes,
/// sizes, symlink targets, and POSIX `cksum` values match `tree` 1-to-1.
pub(crate) fn verify_bom_against_tree(bytes: &[u8], tree: &FileTree) -> Result<BomSummary> {
    if bytes.len() < BOM_HEADER_SIZE {
        return Err(PackageError::invalid_format(
            "BOM",
            "truncated header (fewer than 512 bytes)",
        ));
    }
    let summary = verify_bom(bytes)?;

    let index_offset = read_u32_be(bytes, 16)? as usize;
    let vars_offset = read_u32_be(bytes, 24)? as usize;
    let ptr_count = read_u32_be(bytes, index_offset)? as usize;
    let mut blocks = Vec::with_capacity(ptr_count);
    for i in 0..ptr_count {
        let off = index_offset + 4 + i * 8;
        let addr = read_u32_be(bytes, off)? as usize;
        let len = read_u32_be(bytes, off + 4)? as usize;
        blocks.push((addr, len));
    }
    let var_count = read_u32_be(bytes, vars_offset)? as usize;
    let mut cur = vars_offset + 4;
    let mut paths_idx = 0usize;
    for _ in 0..var_count {
        let block_idx = read_u32_be(bytes, cur)? as usize;
        let name_len = bytes[cur + 4] as usize;
        cur += 5;
        let name = std::str::from_utf8(&bytes[cur..cur + name_len])
            .map_err(|_| PackageError::invalid_format("BOM", "non-UTF-8 BOMVar name"))?;
        cur += name_len;
        if name == "Paths" {
            paths_idx = block_idx;
            break;
        }
    }
    let (p_addr, _) = blocks[paths_idx];
    let root_idx = read_u32_be(bytes, p_addr + 8)? as usize;

    let mut raw_entries = Vec::new();
    collect_bom_tree_entries(bytes, &blocks, root_idx, 0, &mut raw_entries)?;
    let bom_paths = reconstruct_bom_paths(&raw_entries)?;

    if bom_paths.len() != tree.entries.len() {
        return Err(PackageError::invalid_format(
            "PKG",
            format!(
                "BOM entry count ({}) does not match Payload entry count ({})",
                bom_paths.len(),
                tree.entries.len()
            ),
        ));
    }

    for entry in &tree.entries {
        let bom_item = bom_paths.get(&entry.path).ok_or_else(|| {
            PackageError::invalid_format(
                "PKG",
                format!("BOM missing payload path '{}'", entry.path),
            )
        })?;
        let expected_perm = entry.mode & 0o7777;
        match (&entry.kind, bom_item) {
            (EntryKind::Directory, BomItemKind::Dir(mode)) => {
                if *mode != expected_perm {
                    return Err(PackageError::invalid_format(
                        "PKG",
                        format!(
                            "BOM mode mismatch on directory '{}': BOM has 0o{:o}, Payload has 0o{:o}",
                            entry.path, mode, expected_perm
                        ),
                    ));
                }
            }
            (EntryKind::File(data), BomItemKind::File { mode, size, cksum }) => {
                if *mode != expected_perm {
                    return Err(PackageError::invalid_format(
                        "PKG",
                        format!(
                            "BOM mode mismatch on file '{}': BOM has 0o{:o}, Payload has 0o{:o}",
                            entry.path, mode, expected_perm
                        ),
                    ));
                }
                if u64::from(*size) != data.len() as u64 {
                    return Err(PackageError::invalid_format(
                        "PKG",
                        format!(
                            "BOM size mismatch on file '{}': BOM has {}, Payload has {}",
                            entry.path,
                            size,
                            data.len()
                        ),
                    ));
                }
                let expected_cksum = posix_cksum(data);
                if *cksum != expected_cksum {
                    return Err(PackageError::invalid_format(
                        "PKG",
                        format!(
                            "BOM checksum mismatch on file '{}': BOM has {}, Payload has {}",
                            entry.path, cksum, expected_cksum
                        ),
                    ));
                }
            }
            (
                EntryKind::Symlink(target),
                BomItemKind::Symlink {
                    mode,
                    target: bom_target,
                    cksum,
                },
            ) => {
                if *mode != expected_perm {
                    return Err(PackageError::invalid_format(
                        "PKG",
                        format!(
                            "BOM mode mismatch on symlink '{}': BOM has 0o{:o}, Payload has 0o{:o}",
                            entry.path, mode, expected_perm
                        ),
                    ));
                }
                if bom_target != target {
                    return Err(PackageError::invalid_format(
                        "PKG",
                        format!(
                            "BOM symlink target mismatch on '{}': BOM has '{}', Payload has '{}'",
                            entry.path, bom_target, target
                        ),
                    ));
                }
                let expected_cksum = posix_cksum(target.as_bytes());
                if *cksum != expected_cksum {
                    return Err(PackageError::invalid_format(
                        "PKG",
                        format!(
                            "BOM checksum mismatch on symlink '{}': BOM has {}, Payload has {}",
                            entry.path, cksum, expected_cksum
                        ),
                    ));
                }
            }
            _ => {
                return Err(PackageError::invalid_format(
                    "PKG",
                    format!("BOM entry type mismatch on '{}'", entry.path),
                ));
            }
        }
    }

    Ok(summary)
}

struct ParsedBomRecord {
    id: u32,
    parent_id: u32,
    name: String,
    kind: BomItemKind,
}

fn collect_bom_tree_entries(
    bytes: &[u8],
    blocks: &[(usize, usize)],
    node_idx: usize,
    depth: usize,
    out: &mut Vec<ParsedBomRecord>,
) -> Result<()> {
    if depth > 16 {
        return Err(PackageError::invalid_format(
            "BOM",
            "BOMTree depth limit exceeded",
        ));
    }
    let (addr, len) = *blocks
        .get(node_idx)
        .ok_or_else(|| PackageError::invalid_format("BOM", "node index out of range"))?;
    if len < 12 {
        return Err(PackageError::invalid_format(
            "BOM",
            "truncated BOMPaths node",
        ));
    }
    let is_leaf = u16::from_be_bytes([bytes[addr], bytes[addr + 1]]);
    let count = u16::from_be_bytes([bytes[addr + 2], bytes[addr + 3]]) as usize;
    if 12 + count * 8 > len {
        return Err(PackageError::invalid_format(
            "BOM",
            "BOMPaths node entries exceed block length",
        ));
    }
    if is_leaf == 1 {
        for i in 0..count {
            let off = addr + 12 + i * 8;
            let val_idx = read_u32_be(bytes, off)? as usize;
            let key_idx = read_u32_be(bytes, off + 4)? as usize;
            if val_idx == 0 || val_idx >= blocks.len() || key_idx == 0 || key_idx >= blocks.len() {
                return Err(PackageError::invalid_format(
                    "BOM",
                    "leaf entry references out-of-range block",
                ));
            }
            out.push(parse_bom_leaf_record(bytes, blocks, val_idx, key_idx)?);
        }
        Ok(())
    } else if is_leaf == 0 {
        if 12 + (count + 1) * 8 > len {
            return Err(PackageError::invalid_format(
                "BOM",
                "BOMPaths branch node trailing child exceeds block length",
            ));
        }
        for i in 0..=count {
            let off = addr + 12 + i * 8;
            let child_idx = read_u32_be(bytes, off)? as usize;
            let key_idx = read_u32_be(bytes, off + 4)? as usize;
            if child_idx == 0 || child_idx >= blocks.len() {
                return Err(PackageError::invalid_format(
                    "BOM",
                    "branch entry references out-of-range child block",
                ));
            }
            if i < count && (key_idx == 0 || key_idx >= blocks.len()) {
                return Err(PackageError::invalid_format(
                    "BOM",
                    "branch separator references out-of-range key block",
                ));
            }
            collect_bom_tree_entries(bytes, blocks, child_idx, depth + 1, out)?;
        }
        Ok(())
    } else {
        Err(PackageError::invalid_format(
            "BOM",
            format!("invalid BOMPaths isLeaf flag {is_leaf}"),
        ))
    }
}

fn parse_bom_leaf_record(
    bytes: &[u8],
    blocks: &[(usize, usize)],
    val_idx: usize,
    key_idx: usize,
) -> Result<ParsedBomRecord> {
    let (k_addr, k_len) = blocks[key_idx];
    if k_len < 6 {
        return Err(PackageError::invalid_format(
            "BOM",
            "truncated BOMFile key block",
        ));
    }
    let parent_id = read_u32_be(bytes, k_addr)?;
    let raw_name = &bytes[k_addr + 4..k_addr + k_len];
    let name_no_nul = raw_name
        .strip_suffix(&[0])
        .ok_or_else(|| PackageError::invalid_format("BOM", "BOMFile key missing NUL terminator"))?;
    let name = std::str::from_utf8(name_no_nul)
        .map_err(|_| PackageError::invalid_format("BOM", "non-UTF-8 BOMFile name"))?
        .to_string();

    let (v_addr, v_len) = blocks[val_idx];
    if v_len < 8 {
        return Err(PackageError::invalid_format(
            "BOM",
            "truncated BOMPathInfo1 block",
        ));
    }
    let id = read_u32_be(bytes, v_addr)?;
    let info2_idx = read_u32_be(bytes, v_addr + 4)? as usize;
    if info2_idx == 0 || info2_idx >= blocks.len() {
        return Err(PackageError::invalid_format(
            "BOM",
            "BOMPathInfo1 references out-of-range BOMPathInfo2 block",
        ));
    }
    let (i2_addr, i2_len) = blocks[info2_idx];
    let info2 = &bytes[i2_addr..i2_addr + i2_len];
    let kind = decode_path_info2(info2)?;

    Ok(ParsedBomRecord {
        id,
        parent_id,
        name,
        kind,
    })
}

fn decode_path_info2(buf: &[u8]) -> Result<BomItemKind> {
    if buf.len() < 23 {
        return Err(PackageError::invalid_format(
            "BOM",
            "truncated BOMPathInfo2 block",
        ));
    }
    let bom_type = buf[0];
    let mode = u16::from_be_bytes([buf[4], buf[5]]) & 0o7777;
    let size = u32::from_be_bytes([buf[18], buf[19], buf[20], buf[21]]);
    match bom_type {
        BOM_TYPE_DIR => Ok(BomItemKind::Dir(mode)),
        BOM_TYPE_FILE => {
            if buf.len() < 27 {
                return Err(PackageError::invalid_format(
                    "BOM",
                    "truncated file BOMPathInfo2 block",
                ));
            }
            let cksum = u32::from_be_bytes([buf[23], buf[24], buf[25], buf[26]]);
            Ok(BomItemKind::File { mode, size, cksum })
        }
        BOM_TYPE_SYMLINK => {
            if buf.len() < 31 {
                return Err(PackageError::invalid_format(
                    "BOM",
                    "truncated symlink BOMPathInfo2 block",
                ));
            }
            let cksum = u32::from_be_bytes([buf[23], buf[24], buf[25], buf[26]]);
            let link_len = u32::from_be_bytes([buf[27], buf[28], buf[29], buf[30]]) as usize;
            if link_len == 0 || 31 + link_len > buf.len() {
                return Err(PackageError::invalid_format(
                    "BOM",
                    "invalid symlink target length in BOMPathInfo2",
                ));
            }
            let raw_target = &buf[31..31 + link_len];
            let target_no_nul = raw_target.strip_suffix(&[0]).ok_or_else(|| {
                PackageError::invalid_format("BOM", "BOM symlink target missing NUL terminator")
            })?;
            let target = std::str::from_utf8(target_no_nul)
                .map_err(|_| PackageError::invalid_format("BOM", "non-UTF-8 BOM symlink target"))?
                .to_string();
            if target.len() != size as usize {
                return Err(PackageError::invalid_format(
                    "BOM",
                    format!(
                        "BOM symlink size field ({size}) does not match target length ({})",
                        target.len()
                    ),
                ));
            }
            Ok(BomItemKind::Symlink {
                mode,
                target,
                cksum,
            })
        }
        other => Err(PackageError::unsupported(format!(
            "unsupported BOM entry type {other}"
        ))),
    }
}

fn reconstruct_bom_paths(records: &[ParsedBomRecord]) -> Result<BTreeMap<String, BomItemKind>> {
    let mut by_id: BTreeMap<u32, &ParsedBomRecord> = BTreeMap::new();
    let mut root_id: Option<u32> = None;

    for rec in records {
        if by_id.insert(rec.id, rec).is_some() {
            return Err(PackageError::invalid_format(
                "BOM",
                format!("duplicate BOM entry id {}", rec.id),
            ));
        }
        if rec.parent_id == 0 {
            if rec.name != "." || !matches!(rec.kind, BomItemKind::Dir(_)) {
                return Err(PackageError::invalid_format(
                    "BOM",
                    format!("unexpected root BOM entry '{}'", rec.name),
                ));
            }
            if root_id.replace(rec.id).is_some() {
                return Err(PackageError::invalid_format(
                    "BOM",
                    "multiple root '.' entries in BOM",
                ));
            }
        }
    }

    let root_id = root_id
        .ok_or_else(|| PackageError::invalid_format("BOM", "missing root '.' entry in BOM"))?;

    let mut out = BTreeMap::new();
    for rec in records {
        if rec.id == root_id {
            continue;
        }
        let mut parts: Vec<&str> = vec![rec.name.as_str()];
        let mut cur_parent = rec.parent_id;
        let mut hops = 0usize;
        while cur_parent != root_id {
            hops += 1;
            if hops > records.len() {
                return Err(PackageError::invalid_format(
                    "BOM",
                    "cycle in BOM parent links",
                ));
            }
            let parent_rec = by_id.get(&cur_parent).ok_or_else(|| {
                PackageError::invalid_format(
                    "BOM",
                    format!(
                        "BOM entry '{}' references missing parent id {}",
                        rec.name, cur_parent
                    ),
                )
            })?;
            if !matches!(parent_rec.kind, BomItemKind::Dir(_)) {
                return Err(PackageError::invalid_format(
                    "BOM",
                    format!("BOM parent '{}' is not a directory", parent_rec.name),
                ));
            }
            parts.push(parent_rec.name.as_str());
            cur_parent = parent_rec.parent_id;
        }
        parts.reverse();
        let full_path = parts.join("/");
        let cloned = match &rec.kind {
            BomItemKind::Dir(m) => BomItemKind::Dir(*m),
            BomItemKind::File { mode, size, cksum } => BomItemKind::File {
                mode: *mode,
                size: *size,
                cksum: *cksum,
            },
            BomItemKind::Symlink {
                mode,
                target,
                cksum,
            } => BomItemKind::Symlink {
                mode: *mode,
                target: target.clone(),
                cksum: *cksum,
            },
        };
        if out.insert(full_path.clone(), cloned).is_some() {
            return Err(PackageError::invalid_format(
                "BOM",
                format!("duplicate reconstructed BOM path '{full_path}'"),
            ));
        }
    }
    Ok(out)
}

enum BomItemKind {
    Dir(u16),
    File {
        mode: u16,
        size: u32,
        cksum: u32,
    },
    Symlink {
        mode: u16,
        target: String,
        cksum: u32,
    },
}

fn encode_path_info2(kind: &BomItemKind, mtime: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    match kind {
        BomItemKind::Dir(perm) => {
            buf.push(BOM_TYPE_DIR);
            buf.push(1); // unknown0
            buf.extend_from_slice(&0u16.to_be_bytes()); // architecture
            buf.extend_from_slice(&(S_IFDIR | perm).to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes()); // uid
            buf.extend_from_slice(&0u32.to_be_bytes()); // gid
            buf.extend_from_slice(&mtime.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes()); // size
            buf.push(1); // unknown1
            buf.extend_from_slice(&[0u8; 8]); // trailing dev/link fields
        }
        BomItemKind::File { mode, size, cksum } => {
            buf.push(BOM_TYPE_FILE);
            buf.push(1);
            buf.extend_from_slice(&0u16.to_be_bytes());
            buf.extend_from_slice(&(S_IFREG | mode).to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&mtime.to_be_bytes());
            buf.extend_from_slice(&size.to_be_bytes());
            buf.push(1);
            buf.extend_from_slice(&cksum.to_be_bytes());
            buf.extend_from_slice(&[0u8; 8]);
        }
        BomItemKind::Symlink {
            mode,
            target,
            cksum,
        } => {
            buf.push(BOM_TYPE_SYMLINK);
            buf.push(1);
            buf.extend_from_slice(&0u16.to_be_bytes());
            buf.extend_from_slice(&(S_IFLNK | mode).to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&mtime.to_be_bytes());
            buf.extend_from_slice(&(target.len() as u32).to_be_bytes());
            buf.push(1);
            buf.extend_from_slice(&cksum.to_be_bytes());
            let link_len_with_nul = (target.len() + 1) as u32;
            buf.extend_from_slice(&link_len_with_nul.to_be_bytes());
            buf.extend_from_slice(target.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&[0u8; 8]);
        }
    }
    buf
}

fn build_bom_btree(builder: &mut BomBuilder, leaf_pairs: &[(u32, u32)]) -> u32 {
    if leaf_pairs.is_empty() {
        let mut leaf = vec![0u8; BOM_BLOCK_SIZE as usize];
        leaf[0..2].copy_from_slice(&1u16.to_be_bytes());
        return builder.add_block(leaf);
    }

    // Reserve block IDs for leaf chunks so we can wire forward/backward pointers cleanly.
    let chunks: Vec<&[(u32, u32)]> = leaf_pairs.chunks(BOM_MAX_NODE_ENTRIES).collect();
    // Each entry in `level` is `(node_block_idx, max_key_idx)` for B+ tree separators.
    let mut level: Vec<(u32, u32)> = Vec::with_capacity(chunks.len());

    let mut leaf_block_ids = Vec::with_capacity(chunks.len());
    for _ in 0..chunks.len() {
        leaf_block_ids.push(builder.add_block(Vec::new()));
    }

    for (i, chunk) in chunks.iter().enumerate() {
        let forward = if i + 1 < chunks.len() {
            leaf_block_ids[i + 1]
        } else {
            0
        };
        let backward = if i > 0 { leaf_block_ids[i - 1] } else { 0 };
        let mut node = Vec::with_capacity(BOM_BLOCK_SIZE as usize);
        node.extend_from_slice(&1u16.to_be_bytes()); // isLeaf = 1
        node.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        node.extend_from_slice(&forward.to_be_bytes());
        node.extend_from_slice(&backward.to_be_bytes());
        for &(val_idx, key_idx) in *chunk {
            node.extend_from_slice(&val_idx.to_be_bytes());
            node.extend_from_slice(&key_idx.to_be_bytes());
        }
        node.resize(BOM_BLOCK_SIZE as usize, 0);
        builder.set_block(leaf_block_ids[i], node);
        let max_key_idx = chunk.last().expect("non-empty chunk").1;
        level.push((leaf_block_ids[i], max_key_idx));
    }

    // Build branch levels bottom-up until a single root node remains.
    // Apple BOM branch nodes store `count = N - 1` separator pairs `(child_i, max_key_of_child_i)`
    // followed by one trailing `(child_{N-1}, 0)` pointer for keys greater than the last separator.
    while level.len() > 1 {
        let mut branch_chunks: Vec<Vec<(u32, u32)>> = level
            .chunks(BOM_MAX_NODE_ENTRIES)
            .map(|c| c.to_vec())
            .collect();
        // Avoid a degenerate 1-child final branch by borrowing one child from its left sibling.
        if branch_chunks.len() >= 2 && branch_chunks.last().is_some_and(|c| c.len() == 1) {
            let last_idx = branch_chunks.len() - 1;
            let moved = branch_chunks[last_idx - 1]
                .pop()
                .expect("non-empty sibling");
            branch_chunks[last_idx].insert(0, moved);
        }

        let mut next_level = Vec::with_capacity(branch_chunks.len());
        let mut branch_ids = Vec::with_capacity(branch_chunks.len());
        for _ in 0..branch_chunks.len() {
            branch_ids.push(builder.add_block(Vec::new()));
        }
        for (i, chunk) in branch_chunks.iter().enumerate() {
            let forward = if i + 1 < branch_chunks.len() {
                branch_ids[i + 1]
            } else {
                0
            };
            let backward = if i > 0 { branch_ids[i - 1] } else { 0 };
            let sep_count = (chunk.len() - 1) as u16;
            let mut node = Vec::with_capacity(BOM_BLOCK_SIZE as usize);
            node.extend_from_slice(&0u16.to_be_bytes()); // isLeaf = 0
            node.extend_from_slice(&sep_count.to_be_bytes());
            node.extend_from_slice(&forward.to_be_bytes());
            node.extend_from_slice(&backward.to_be_bytes());
            for &(child_idx, max_key_idx) in &chunk[..chunk.len() - 1] {
                node.extend_from_slice(&child_idx.to_be_bytes());
                node.extend_from_slice(&max_key_idx.to_be_bytes());
            }
            let &(last_child_idx, last_max_key_idx) = chunk.last().expect("non-empty branch");
            node.extend_from_slice(&last_child_idx.to_be_bytes());
            node.extend_from_slice(&0u32.to_be_bytes());
            node.resize(BOM_BLOCK_SIZE as usize, 0);
            builder.set_block(branch_ids[i], node);
            next_level.push((branch_ids[i], last_max_key_idx));
        }
        level = next_level;
    }

    level[0].0
}

/// POSIX `cksum` CRC-32 (polynomial `0x04C11DB7`, MSB-first, length appended in
/// little-endian octets without leading zero bytes, final XOR `0xFFFFFFFF`).
///
/// This is the checksum format used by Apple's BOM (`lsbom`).
pub fn posix_cksum(data: &[u8]) -> u32 {
    const POLY: u32 = 0x04C1_1DB7;
    let mut crc: u32 = 0;

    let step = |crc: &mut u32, byte: u8| {
        *crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            if (*crc & 0x8000_0000) != 0 {
                *crc = (*crc << 1) ^ POLY;
            } else {
                *crc <<= 1;
            }
        }
    };

    for &b in data {
        step(&mut crc, b);
    }

    let mut len = data.len() as u64;
    while len != 0 {
        step(&mut crc, (len & 0xFF) as u8);
        len >>= 8;
    }

    !crc
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| PackageError::invalid_format("BOM", "unexpected EOF"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
