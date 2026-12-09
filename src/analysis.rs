use crate::{Result, sha256};
use goblin::pe::PE;
use iced_x86::{Decoder, DecoderOptions, OpKind};
use pdb::FallibleIterator;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, path::Path};

pub const LEGACY_ORIGINAL: &str =
    "069ae926409dd45dc64e4cff591246fc09fa41f1689acb09d123792513d2a377";
pub const LEGACY_PATCHED: &str = "bf5fbe331836a749bea9f2433053ad029c54ee0323fec01678f4c9d56d314c1f";
const INSERT: &str = "?InsertSymbol@CompositionEditorPinyin@ChxIME@@UEAAJPEBUSTRING_KEY_EVENT@2@@Z";
const RULES: &str = include_str!("../rules.json");

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub original_sha256: String,
    pub patched_sha256: String,
    pub file_offset: usize,
    pub rva: u32,
    pub original_bytes: [u8; 2],
    pub pdb_key: String,
    pub rule: String,
}

#[derive(Serialize, Deserialize)]
pub struct SymbolInfo {
    pub key: String,
    pub url: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct InstructionRule {
    bytes: Vec<u8>,
    reference: String,
}

#[derive(Serialize, Deserialize)]
struct RuleSet {
    functions: BTreeMap<String, Vec<InstructionRule>>,
    patch_instruction: usize,
}

pub fn pe(data: &[u8]) -> Result<PE<'_>> {
    let image = PE::parse(data)?;
    if !image.is_64 || !image.is_lib || image.header.coff_header.machine != 0x8664 {
        return Err("Only x64 PE DLLs are supported.".into());
    }
    Ok(image)
}

pub fn offset(image: &PE<'_>, data: &[u8], rva: u32, size: usize) -> Result<usize> {
    let mut matches = image.sections.iter().filter_map(|section| {
        let delta = rva.checked_sub(section.virtual_address)? as usize;
        let end = delta.checked_add(size)?;
        if end > section.size_of_raw_data as usize {
            return None;
        }
        let start = (section.pointer_to_raw_data as usize).checked_add(delta)?;
        (start.checked_add(size)? <= data.len()).then_some(start)
    });
    let result = matches.next().ok_or("RVA is not backed by file data")?;
    if matches.next().is_some() {
        return Err("Overlapping PE sections".into());
    }
    Ok(result)
}

pub fn symbol_info(data: &[u8]) -> Result<SymbolInfo> {
    let image = pe(data)?;
    let cv = image
        .debug_data
        .as_ref()
        .and_then(|d| d.codeview_pdb70_debug_info.as_ref())
        .ok_or("Missing RSDS debug identity")?;
    let name = std::str::from_utf8(cv.filename)?
        .trim_end_matches('\0')
        .rsplit(['\\', '/'])
        .next()
        .ok_or("Missing PDB name")?;
    if !name.eq_ignore_ascii_case("InputService.pdb") {
        return Err("Unexpected PDB name".into());
    }
    let g = cv.signature;
    let key = format!(
        "{:08X}{:04X}{:04X}{}{:X}",
        u32::from_le_bytes(g[0..4].try_into()?),
        u16::from_le_bytes(g[4..6].try_into()?),
        u16::from_le_bytes(g[6..8].try_into()?),
        g[8..]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>(),
        cv.age
    );
    Ok(SymbolInfo {
        url: format!(
            "https://msdl.microsoft.com/download/symbols/InputService.pdb/{key}/InputService.pdb"
        ),
        key,
    })
}

struct Symbols {
    by_name: BTreeMap<String, u32>,
    by_rva: BTreeMap<u32, Vec<String>>,
}

impl Symbols {
    fn read(data: &[u8], path: &Path) -> Result<Self> {
        let image = pe(data)?;
        let cv = image
            .debug_data
            .as_ref()
            .and_then(|d| d.codeview_pdb70_debug_info.as_ref())
            .ok_or("No CodeView identity")?;
        if std::fs::metadata(path)?.len() > 256 * 1024 * 1024 {
            return Err("PDB exceeds size limit".into());
        }
        let mut pdb = pdb::PDB::open(File::open(path)?)?;
        let info = pdb.pdb_information()?;
        // PDB information age may advance when public symbols are stripped; DBI age tracks the image.
        if info.guid.to_bytes_le() != cv.signature || info.age < cv.age {
            return Err("PDB GUID/age does not match DLL".into());
        }
        if let Some(age) = pdb.debug_information()?.age()
            && age != cv.age
        {
            return Err("PDB DBI age mismatch".into());
        }
        let addresses = pdb.address_map()?;
        let table = pdb.global_symbols()?;
        let mut iter = table.iter();
        let mut symbols = Self {
            by_name: BTreeMap::new(),
            by_rva: BTreeMap::new(),
        };
        while let Some(symbol) = iter.next()? {
            if let Ok(pdb::SymbolData::Public(public)) = symbol.parse()
                && let Some(rva) = public.offset.to_rva(&addresses)
            {
                let name = public.name.to_string().into_owned();
                if let Some(previous) = symbols.by_name.insert(name.clone(), rva.0)
                    && previous != rva.0
                {
                    return Err("Ambiguous public symbol".into());
                }
                symbols.by_rva.entry(rva.0).or_default().push(name);
            }
        }
        for names in symbols.by_rva.values_mut() {
            names.sort();
            names.dedup();
        }
        Ok(symbols)
    }

    fn address(&self, name: &str) -> Result<u32> {
        self.by_name
            .get(name)
            .copied()
            .ok_or_else(|| format!("Required symbol missing: {name}").into())
    }

    fn reference(&self, image: &PE<'_>, data: &[u8], rva: u32) -> Result<String> {
        if let Some(names) = self.by_rva.get(&rva) {
            if names
                .iter()
                .any(|n| n.starts_with("_guard_dispatch_icall$thunk$"))
            {
                return Ok("symbol:_guard_dispatch_icall$thunk".into());
            }
            return Ok(format!("symbol:{}", names.join("|")));
        }
        let at = offset(image, data, rva, 32)?;
        Ok(format!("data:{}", sha256(&data[at..at + 32])?))
    }
}

fn function_end(image: &PE<'_>, data: &[u8], symbols: &Symbols, start: u32) -> Result<u32> {
    if let Some(section) = image
        .sections
        .iter()
        .find(|s| s.name().ok() == Some(".pdata"))
    {
        let at = offset(
            image,
            data,
            section.virtual_address,
            section.size_of_raw_data as usize,
        )?;
        for entry in data[at..at + section.size_of_raw_data as usize]
            .as_chunks::<12>()
            .0
        {
            if u32::from_le_bytes(entry[..4].try_into()?) == start {
                let end = u32::from_le_bytes(entry[4..8].try_into()?);
                if end > start && end - start <= 16384 {
                    return Ok(end);
                }
                return Err("Invalid runtime function boundary".into());
            }
        }
    }
    // Leaf functions have no unwind entry; use the next named symbol and validate every byte.
    let end = *symbols
        .by_rva
        .range((std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded))
        .next()
        .ok_or("Leaf function boundary unavailable")?
        .0;
    if end <= start || end - start > 512 {
        return Err("Unverified leaf function extent".into());
    }
    Ok(end)
}

fn decode_function(
    image: &PE<'_>,
    data: &[u8],
    symbols: &Symbols,
    name: &str,
) -> Result<(Vec<InstructionRule>, Vec<u32>)> {
    let start = symbols.address(name)?;
    let end = function_end(image, data, symbols, start)?;
    let length = (end - start) as usize;
    let at = offset(image, data, start, length)?;
    if !image.sections.iter().any(|s| {
        s.characteristics & 0x2000_0000 != 0
            && start >= s.virtual_address
            && u64::from(end) <= u64::from(s.virtual_address) + u64::from(s.size_of_raw_data)
    }) {
        return Err("Function outside executable section".into());
    }
    let code = &data[at..at + length];
    let mut decoder = Decoder::with_ip(64, code, u64::from(start), DecoderOptions::NONE);
    let mut rules = Vec::new();
    let mut locations = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return Err(format!("Invalid instruction in {name}").into());
        }
        let ip = instruction.ip() as u32;
        locations.push(ip);
        let constant = decoder.get_constant_offsets(&instruction);
        let mut bytes =
            code[(ip - start) as usize..(ip - start) as usize + instruction.len()].to_vec();
        let mut reference = String::new();
        if matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        ) {
            let target = u32::try_from(instruction.near_branch_target())?;
            reference = if target >= start && target < end {
                format!("local:{}", target - start)
            } else {
                symbols.reference(image, data, target)?
            };
            bytes[constant.immediate_offset()
                ..constant.immediate_offset() + constant.immediate_size()]
                .fill(0);
        }
        if instruction.is_ip_rel_memory_operand() {
            let target = u32::try_from(instruction.ip_rel_memory_address())?;
            reference = symbols.reference(image, data, target)?;
            bytes[constant.displacement_offset()
                ..constant.displacement_offset() + constant.displacement_size()]
                .fill(0);
        }
        rules.push(InstructionRule { bytes, reference });
    }
    Ok((rules, locations))
}

fn verify_bindings(image: &PE<'_>, data: &[u8], symbols: &Symbols) -> Result<()> {
    let table = symbols.address("??_7ProcessorContext@ChxIME@@6B@")?;
    for (slot, name) in [
        (0x78, "?IsEnglishMode@ProcessorContext@ChxIME@@UEBAJXZ"),
        (0x80, "?IsFullShape@ProcessorContext@ChxIME@@UEBAJXZ"),
        (
            0x88,
            "?IsChinesePunctuation@ProcessorContext@ChxIME@@UEBAJXZ",
        ),
        (0x170, "?ToggleInputMode@ProcessorContext@ChxIME@@UEAAJK@Z"),
        (
            0x180,
            "?GetConversionMode@ProcessorContext@ChxIME@@UEBAJPEAK@Z",
        ),
    ] {
        let at = offset(image, data, table + slot, 8)?;
        let value = u64::from_le_bytes(data[at..at + 8].try_into()?);
        if value != image.image_base + u64::from(symbols.address(name)?) {
            return Err("ProcessorContext interface layout changed".into());
        }
    }
    let text: Vec<u8> = "UseEnglishPunctuationsInChineseInputMode"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let occurrences: Vec<_> = data
        .windows(text.len())
        .enumerate()
        .filter(|(_, s)| *s == text)
        .map(|(i, _)| i)
        .collect();
    if occurrences.is_empty()
        || occurrences
            .iter()
            .any(|at| *at < 4 || data[at - 4..*at] != [0x1a, 0, 0, 0])
    {
        return Err("Punctuation setting identity changed".into());
    }
    Ok(())
}

pub fn analyze(data: &[u8], pdb_path: &Path) -> Result<Manifest> {
    let image = pe(data)?;
    let symbols = Symbols::read(data, pdb_path)?;
    let rules: RuleSet = serde_json::from_str(RULES)?;
    if rules.functions.len() < 10 {
        return Err("Incomplete bundled analysis rules".into());
    }
    verify_bindings(&image, data, &symbols)?;
    let mut site = None;
    for (name, expected) in &rules.functions {
        let (actual, locations) = decode_function(&image, data, &symbols, name)?;
        if &actual != expected {
            return Err(format!(
                "Instruction/call structure changed in {name}; refusing automatic patch."
            )
            .into());
        }
        if name == INSERT {
            site = locations.get(rules.patch_instruction).copied();
        }
    }
    let rva = site.ok_or("Patch instruction not found")?;
    let file_offset = offset(&image, data, rva, 2)?;
    let original_bytes: [u8; 2] = data[file_offset..file_offset + 2].try_into()?;
    if original_bytes != [0x75, 0x0e] {
        return Err("Unexpected branch encoding".into());
    }
    let mut patched = data.to_vec();
    patched[file_offset..file_offset + 2].copy_from_slice(&[0x90, 0x90]);
    Ok(Manifest {
        schema: 1,
        original_sha256: sha256(data)?,
        patched_sha256: sha256(&patched)?,
        file_offset,
        rva,
        original_bytes,
        pdb_key: symbol_info(data)?.key,
        rule: "chs-punctuation-v1".into(),
    })
}

pub fn verify_pair(original: &[u8], patched: &[u8], manifest: &Manifest) -> Result<()> {
    if manifest.schema != 1
        || manifest.rule != "chs-punctuation-v1"
        || manifest.original_bytes != [0x75, 0x0e]
        || sha256(original)? != manifest.original_sha256
        || sha256(patched)? != manifest.patched_sha256
    {
        return Err("Backup or patch manifest hash mismatch".into());
    }
    let image = pe(original)?;
    let at = offset(&image, original, manifest.rva, 2)?;
    let image_size = image
        .header
        .optional_header
        .ok_or("Missing PE optional header")?
        .windows_fields
        .size_of_image;
    if u64::from(manifest.rva) + 2 > u64::from(image_size)
        || manifest.pdb_key != symbol_info(original)?.key
        || !image.sections.iter().any(|s| {
            s.characteristics & 0x2000_0000 != 0
                && manifest.rva >= s.virtual_address
                && u64::from(manifest.rva) + 2
                    <= u64::from(s.virtual_address) + u64::from(s.size_of_raw_data)
        })
    {
        return Err(
            "Manifest is not bound to an executable image location and PDB identity".into(),
        );
    }
    if at != manifest.file_offset
        || original.get(at..at + 2) != Some(manifest.original_bytes.as_slice())
    {
        return Err("Manifest address/original bytes mismatch".into());
    }
    let mut expected = original.to_vec();
    expected[at..at + 2].copy_from_slice(&[0x90, 0x90]);
    if expected != patched {
        return Err("Unexpected changes outside the patch site".into());
    }
    Ok(())
}

pub fn legacy_manifest(original: &[u8]) -> Result<Manifest> {
    if sha256(original)? != LEGACY_ORIGINAL {
        return Err("Not the supported legacy backup".into());
    }
    Ok(Manifest {
        schema: 1,
        original_sha256: LEGACY_ORIGINAL.into(),
        patched_sha256: LEGACY_PATCHED.into(),
        file_offset: 0x2baac8,
        rva: 0x2baac8,
        original_bytes: [0x75, 0x0e],
        pdb_key: symbol_info(original)?.key,
        rule: "chs-punctuation-v1".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_images_fail_closed() {
        for data in [vec![], vec![0; 8192], b"MZ".to_vec()] {
            assert!(symbol_info(&data).is_err());
            assert!(legacy_manifest(&data).is_err());
        }
    }

    #[test]
    #[ignore = "Requires the original Microsoft DLL and matching PDB via PUNCFIX_BASELINE/PUNCFIX_PDB"]
    fn baseline_regressions() -> Result<()> {
        let original = std::fs::read(std::env::var("PUNCFIX_BASELINE")?)?;
        let pdb_path = std::env::var("PUNCFIX_PDB")?;
        let pdb_path = Path::new(&pdb_path);
        let mut manifest = analyze(&original, pdb_path)?;
        assert_eq!(manifest, legacy_manifest(&original)?);
        let patched = crate::patch(&original, &manifest)?;
        assert_eq!(sha256(&patched)?, LEGACY_PATCHED);
        assert!(analyze(&patched, pdb_path).is_err());
        manifest.rva += 1;
        assert!(verify_pair(&original, &patched, &manifest).is_err());
        manifest.rva -= 1;
        manifest.file_offset = usize::MAX;
        assert!(crate::patch(&original, &manifest).is_err());
        let mut changed = original.clone();
        let rsds = changed
            .windows(20)
            .position(|b| {
                b.starts_with(b"RSDS")
                    && b[4..20]
                        == [
                            0xab, 0x9c, 0xe5, 0xdf, 0x94, 0x1e, 0xd0, 0xc3, 0x73, 0xd1, 0xf8, 0xf8,
                            0x97, 0xd1, 0x5f, 0xee,
                        ]
            })
            .ok_or("Baseline RSDS missing")?;
        changed[rsds + 4] ^= 1;
        assert!(
            analyze(&changed, pdb_path)
                .unwrap_err()
                .to_string()
                .contains("GUID/age")
        );
        let image = pe(&original)?;
        let symbols = Symbols::read(&original, pdb_path)?;
        let rules: RuleSet = serde_json::from_str(RULES)?;
        for name in rules.functions.keys() {
            let mut changed = original.clone();
            let at = offset(&image, &original, symbols.address(name)?, 1)?;
            changed[at] ^= 1;
            assert!(
                analyze(&changed, pdb_path).is_err(),
                "Mutation accepted: {name}"
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "Generate reviewed baseline rules only from the pinned original and matching PDB"]
    fn generate_baseline() -> Result<()> {
        let data = std::fs::read(std::env::var("PUNCFIX_BASELINE")?)?;
        assert_eq!(sha256(&data)?, LEGACY_ORIGINAL);
        let pdb_path = std::env::var("PUNCFIX_PDB")?;
        let image = pe(&data)?;
        let symbols = Symbols::read(&data, Path::new(&pdb_path))?;
        verify_bindings(&image, &data, &symbols)?;
        let mut functions = BTreeMap::new();
        for prefix in [
            "?InsertSymbol@CompositionEditorPinyin@ChxIME",
            "?InsertSymbolWorker@CompositionEditorBase@ChxIME",
            "?GetConversionModeCompliantSymbol@SymbolPicker@ChxIME",
            "?GetConversionModeCompliantSymbolString@SymbolPicker@ChxIME",
            "?IsInsertingSlashSymbol@CompositionEditorBase@ChxIME",
            "?ToggleInputMode@ProcessorContext@ChxIME",
            "?IsChinesePunctuation@ProcessorContext@ChxIME",
            "?GetConversionMode@ProcessorContext@ChxIME",
            "?InitiateConversionMode@InputScopeMode@ChxIME",
            "?OnImeSwitching@CompositionEditorPinyin@ChxIME",
            "?OnFocusChanged@CompositionEditorPinyin@ChxIME",
        ] {
            let names: Vec<_> = symbols
                .by_name
                .keys()
                .filter(|n| n.starts_with(prefix))
                .collect();
            assert_eq!(names.len(), 1, "{prefix}");
            let name = names[0];
            functions.insert(
                name.clone(),
                decode_function(&image, &data, &symbols, name)?.0,
            );
        }
        let (_, locations) = decode_function(&image, &data, &symbols, INSERT)?;
        let patch_instruction = locations
            .iter()
            .position(|r| *r == 0x2baac8)
            .ok_or("Baseline site missing")?;
        std::fs::write(
            "rules.json",
            serde_json::to_string_pretty(&RuleSet {
                functions,
                patch_instruction,
            })?,
        )?;
        Ok(())
    }
}
