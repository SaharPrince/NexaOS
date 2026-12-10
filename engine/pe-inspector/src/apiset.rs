//! Bounded parser and resolver for the Windows API Set namespace (schema v6).
//!
//! API-set names identify contracts, not files. The operating-system schema
//! redirects each contract to an implementation DLL, optionally selecting an
//! override for a particular importing module. This module parses only the
//! v6 binary layout; it never inspects process memory or loads a host DLL.

use std::fmt;

const HEADER_SIZE: usize = 28;
const ENTRY_SIZE: usize = 24;
const HASH_SIZE: usize = 8;
const VALUE_SIZE: usize = 20;
const MAX_SCHEMA_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTRACTS: usize = 65_536;
const MAX_VALUES: usize = 262_144;
const MAX_VALUES_PER_CONTRACT: usize = 4096;
const MAX_STRING_BYTES: usize = 1024;
const MAX_MODULE_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiSetSchemaError {
    TruncatedHeader,
    UnsupportedVersion(u32),
    InvalidDeclaredSize,
    SchemaTooLarge,
    TooManyContracts,
    TooManyValues,
    InvalidRange(&'static str),
    InvalidStringLength(&'static str),
    InvalidUtf16(&'static str),
    InvalidContractName,
    InvalidModuleName(&'static str),
    InvalidHashedLength,
    DuplicateContract,
    DuplicateImporter,
    InvalidHashIndex,
}

impl fmt::Display for ApiSetSchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid Windows API Set namespace: {self:?}")
    }
}

impl std::error::Error for ApiSetSchemaError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiSetHostV6 {
    importer: Option<String>,
    host: String,
}

impl ApiSetHostV6 {
    pub fn importer(&self) -> Option<&str> {
        self.importer.as_deref()
    }

    pub fn host(&self) -> &str {
        &self.host
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiSetContractV6 {
    name: String,
    hashed_length: u32,
    hosts: Vec<ApiSetHostV6>,
}

impl ApiSetContractV6 {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn hashed_length(&self) -> u32 {
        self.hashed_length
    }

    pub fn hosts(&self) -> &[ApiSetHostV6] {
        &self.hosts
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiSetSchemaV6 {
    contracts: Vec<ApiSetContractV6>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiSetResolveError {
    NotApiSetContract,
    ContractNotFound,
    HostMappingNotFound,
}

impl fmt::Display for ApiSetResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "API Set resolution failed: {self:?}")
    }
}

impl std::error::Error for ApiSetResolveError {}

fn read_u32(bytes: &[u8], offset: usize, field: &'static str) -> Result<u32, ApiSetSchemaError> {
    let end = offset
        .checked_add(4)
        .ok_or(ApiSetSchemaError::InvalidRange(field))?;
    let value = bytes
        .get(offset..end)
        .ok_or(ApiSetSchemaError::InvalidRange(field))?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn checked_range(
    bytes: &[u8],
    offset: u32,
    length: usize,
    field: &'static str,
) -> Result<std::ops::Range<usize>, ApiSetSchemaError> {
    let start = usize::try_from(offset).map_err(|_| ApiSetSchemaError::InvalidRange(field))?;
    let end = start
        .checked_add(length)
        .ok_or(ApiSetSchemaError::InvalidRange(field))?;
    if end > bytes.len() {
        return Err(ApiSetSchemaError::InvalidRange(field));
    }
    Ok(start..end)
}

fn read_utf16(
    bytes: &[u8],
    offset: u32,
    length: u32,
    field: &'static str,
) -> Result<String, ApiSetSchemaError> {
    let length =
        usize::try_from(length).map_err(|_| ApiSetSchemaError::InvalidStringLength(field))?;
    if length == 0
        || length > MAX_STRING_BYTES
        || !length.is_multiple_of(2)
        || !offset.is_multiple_of(2)
    {
        return Err(ApiSetSchemaError::InvalidStringLength(field));
    }
    let range = checked_range(bytes, offset, length, field)?;
    let words = bytes[range]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect::<Vec<_>>();
    let value = String::from_utf16(&words).map_err(|_| ApiSetSchemaError::InvalidUtf16(field))?;
    if value.is_empty() || value.chars().any(|character| character == '\0') {
        return Err(ApiSetSchemaError::InvalidStringLength(field));
    }
    Ok(value)
}

fn normalized_module_name(value: &str) -> Result<String, ApiSetResolveError> {
    let leaf = value.rsplit(['/', '\\']).next().unwrap_or(value);
    let lowercase = leaf.to_ascii_lowercase();
    let without_extension = lowercase.strip_suffix(".dll").unwrap_or(&lowercase);
    if without_extension.is_empty()
        || without_extension.len() > MAX_MODULE_BYTES
        || without_extension
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(ApiSetResolveError::NotApiSetContract);
    }
    Ok(without_extension.to_owned())
}

pub fn is_api_set_contract_name(value: &str) -> bool {
    normalized_module_name(value)
        .is_ok_and(|name| name.starts_with("api-") || name.starts_with("ext-"))
}

impl ApiSetSchemaV6 {
    /// Parse a bounded Windows API Set namespace v6 blob.
    /// Offsets are relative to the beginning of the blob; trailing bytes beyond
    /// the declared Size are ignored.
    pub fn parse(input: &[u8]) -> Result<Self, ApiSetSchemaError> {
        if input.len() < HEADER_SIZE {
            return Err(ApiSetSchemaError::TruncatedHeader);
        }
        let version = read_u32(input, 0, "version")?;
        if version != 6 {
            return Err(ApiSetSchemaError::UnsupportedVersion(version));
        }
        let declared_size = usize::try_from(read_u32(input, 4, "size")?)
            .map_err(|_| ApiSetSchemaError::InvalidDeclaredSize)?;
        if declared_size < HEADER_SIZE || declared_size > input.len() {
            return Err(ApiSetSchemaError::InvalidDeclaredSize);
        }
        if declared_size > MAX_SCHEMA_BYTES {
            return Err(ApiSetSchemaError::SchemaTooLarge);
        }
        let bytes = &input[..declared_size];
        let count = usize::try_from(read_u32(bytes, 12, "count")?)
            .map_err(|_| ApiSetSchemaError::TooManyContracts)?;
        if count > MAX_CONTRACTS {
            return Err(ApiSetSchemaError::TooManyContracts);
        }
        let entry_offset = read_u32(bytes, 16, "entry offset")?;
        let hash_offset = read_u32(bytes, 20, "hash offset")?;
        if !entry_offset.is_multiple_of(4) || !hash_offset.is_multiple_of(4) {
            return Err(ApiSetSchemaError::InvalidRange("table alignment"));
        }
        let entries_size = count
            .checked_mul(ENTRY_SIZE)
            .ok_or(ApiSetSchemaError::InvalidRange("namespace entries"))?;
        checked_range(bytes, entry_offset, entries_size, "namespace entries")?;

        // Lookup uses a bounded linear scan, but the on-disk hash table is still
        // validated so malformed indexes cannot be accepted as trusted schema.
        let hashes_size = count
            .checked_mul(HASH_SIZE)
            .ok_or(ApiSetSchemaError::InvalidRange("hash entries"))?;
        let hashes = checked_range(bytes, hash_offset, hashes_size, "hash entries")?;
        let mut seen_indices = vec![false; count];
        for index in 0..count {
            let record = hashes.start + index * HASH_SIZE;
            let namespace_index = usize::try_from(read_u32(bytes, record + 4, "hash index")?)
                .map_err(|_| ApiSetSchemaError::InvalidHashIndex)?;
            if namespace_index >= count || seen_indices[namespace_index] {
                return Err(ApiSetSchemaError::InvalidHashIndex);
            }
            seen_indices[namespace_index] = true;
        }

        let mut contracts: Vec<ApiSetContractV6> = Vec::new();
        contracts
            .try_reserve_exact(count)
            .map_err(|_| ApiSetSchemaError::TooManyContracts)?;
        let mut total_values = 0usize;

        for index in 0..count {
            let entry = usize::try_from(entry_offset)
                .map_err(|_| ApiSetSchemaError::InvalidRange("namespace entry"))?
                .checked_add(index * ENTRY_SIZE)
                .ok_or(ApiSetSchemaError::InvalidRange("namespace entry"))?;
            let name_offset = read_u32(bytes, entry + 4, "contract name offset")?;
            let name_length = read_u32(bytes, entry + 8, "contract name length")?;
            let hashed_length = read_u32(bytes, entry + 12, "contract hashed length")?;
            let value_offset = read_u32(bytes, entry + 16, "value offset")?;
            let value_count = usize::try_from(read_u32(bytes, entry + 20, "value count")?)
                .map_err(|_| ApiSetSchemaError::TooManyValues)?;

            if hashed_length == 0
                || hashed_length > name_length
                || !hashed_length.is_multiple_of(2)
            {
                return Err(ApiSetSchemaError::InvalidHashedLength);
            }
            let name = read_utf16(bytes, name_offset, name_length, "contract name")?;
            if name
                .chars()
                .any(|character| character == '/' || character == '\\')
                || !is_api_set_contract_name(&name)
            {
                return Err(ApiSetSchemaError::InvalidContractName);
            }
            if contracts
                .iter()
                .any(|previous| previous.name.eq_ignore_ascii_case(&name))
            {
                return Err(ApiSetSchemaError::DuplicateContract);
            }

            if value_count > MAX_VALUES_PER_CONTRACT {
                return Err(ApiSetSchemaError::TooManyValues);
            }
            total_values = total_values
                .checked_add(value_count)
                .ok_or(ApiSetSchemaError::TooManyValues)?;
            if total_values > MAX_VALUES {
                return Err(ApiSetSchemaError::TooManyValues);
            }
            let value_bytes = value_count
                .checked_mul(VALUE_SIZE)
                .ok_or(ApiSetSchemaError::InvalidRange("value entries"))?;
            if value_count > 0 {
                if !value_offset.is_multiple_of(4) {
                    return Err(ApiSetSchemaError::InvalidRange("value alignment"));
                }
                checked_range(bytes, value_offset, value_bytes, "value entries")?;
            }

            let mut hosts = Vec::new();
            hosts
                .try_reserve_exact(value_count)
                .map_err(|_| ApiSetSchemaError::TooManyValues)?;
            let mut seen_importers: Vec<String> = Vec::new();
            let mut has_default = false;

            for value_index in 0..value_count {
                let value_entry = usize::try_from(value_offset)
                    .map_err(|_| ApiSetSchemaError::InvalidRange("value entry"))?
                    .checked_add(value_index * VALUE_SIZE)
                    .ok_or(ApiSetSchemaError::InvalidRange("value entry"))?;
                let importer_offset = read_u32(bytes, value_entry + 4, "importer offset")?;
                let importer_length = read_u32(bytes, value_entry + 8, "importer length")?;
                let host_offset = read_u32(bytes, value_entry + 12, "host offset")?;
                let host_length = read_u32(bytes, value_entry + 16, "host length")?;

                let importer = if importer_length == 0 {
                    if has_default {
                        return Err(ApiSetSchemaError::DuplicateImporter);
                    }
                    has_default = true;
                    None
                } else {
                    let value =
                        read_utf16(bytes, importer_offset, importer_length, "importer name")?;
                    let normalized = normalized_module_name(&value)
                        .map_err(|_| ApiSetSchemaError::InvalidModuleName("importer"))?;
                    if seen_importers.contains(&normalized) {
                        return Err(ApiSetSchemaError::DuplicateImporter);
                    }
                    seen_importers.push(normalized);
                    Some(value)
                };

                let host = read_utf16(bytes, host_offset, host_length, "host name")?;
                let normalized_host = normalized_module_name(&host)
                    .map_err(|_| ApiSetSchemaError::InvalidModuleName("host"))?;
                if host
                    .chars()
                    .any(|character| character == '/' || character == '\\')
                    || normalized_host.starts_with("api-")
                    || normalized_host.starts_with("ext-")
                {
                    return Err(ApiSetSchemaError::InvalidModuleName("host"));
                }
                hosts.push(ApiSetHostV6 { importer, host });
            }

            contracts.push(ApiSetContractV6 {
                name,
                hashed_length,
                hosts,
            });
        }

        Ok(Self { contracts })
    }

    pub fn contract_count(&self) -> usize {
        self.contracts.len()
    }

    pub fn contracts(&self) -> &[ApiSetContractV6] {
        &self.contracts
    }

    /// Resolve an API-set contract using an importer-specific override first,
    /// then the contract's default host. No host DLL is loaded here.
    pub fn resolve_contract(
        &self,
        contract_name: &str,
        importing_module: Option<&str>,
    ) -> Result<&str, ApiSetResolveError> {
        let contract = normalized_module_name(contract_name)?;
        if !contract.starts_with("api-") && !contract.starts_with("ext-") {
            return Err(ApiSetResolveError::NotApiSetContract);
        }
        let entry = self
            .contracts
            .iter()
            .find(|candidate| {
                normalized_module_name(&candidate.name).is_ok_and(|name| name == contract)
            })
            .ok_or(ApiSetResolveError::ContractNotFound)?;

        if let Some(importer_name) = importing_module {
            let importer = normalized_module_name(importer_name)?;
            if let Some(host) = entry.hosts.iter().find(|candidate| {
                candidate
                    .importer
                    .as_deref()
                    .and_then(|name| normalized_module_name(name).ok())
                    .is_some_and(|name| name == importer)
            }) {
                return Ok(host.host());
            }
        }

        entry
            .hosts
            .iter()
            .find(|candidate| candidate.importer.is_none())
            .map(ApiSetHostV6::host)
            .ok_or(ApiSetResolveError::HostMappingNotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn append_utf16(bytes: &mut Vec<u8>, value: &str) -> (u32, u32) {
        let offset = u32::try_from(bytes.len()).unwrap();
        for word in value.encode_utf16() {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        (offset, u32::try_from(bytes.len()).unwrap() - offset)
    }

    fn sample_schema() -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_SIZE + ENTRY_SIZE + HASH_SIZE + 2 * VALUE_SIZE];
        let contract = append_utf16(&mut bytes, "api-ms-win-core-file-l1-2-0");
        let importer = append_utf16(&mut bytes, "special.dll");
        let default_host = append_utf16(&mut bytes, "kernelbase.dll");
        let override_host = append_utf16(&mut bytes, "special-file-host.dll");

        write_u32(&mut bytes, 0, 6);
        write_u32(&mut bytes, 12, 1);
        write_u32(&mut bytes, 16, HEADER_SIZE as u32);
        write_u32(&mut bytes, 20, (HEADER_SIZE + ENTRY_SIZE) as u32);
        write_u32(&mut bytes, 24, 31);

        let entry = HEADER_SIZE;
        write_u32(&mut bytes, entry + 4, contract.0);
        write_u32(&mut bytes, entry + 8, contract.1);
        write_u32(&mut bytes, entry + 12, contract.1);
        write_u32(
            &mut bytes,
            entry + 16,
            (HEADER_SIZE + ENTRY_SIZE + HASH_SIZE) as u32,
        );
        write_u32(&mut bytes, entry + 20, 2);

        let hash = HEADER_SIZE + ENTRY_SIZE;
        write_u32(&mut bytes, hash + 4, 0);

        let values = HEADER_SIZE + ENTRY_SIZE + HASH_SIZE;
        write_u32(&mut bytes, values + 12, default_host.0);
        write_u32(&mut bytes, values + 16, default_host.1);
        write_u32(&mut bytes, values + VALUE_SIZE + 4, importer.0);
        write_u32(&mut bytes, values + VALUE_SIZE + 8, importer.1);
        write_u32(&mut bytes, values + VALUE_SIZE + 12, override_host.0);
        write_u32(&mut bytes, values + VALUE_SIZE + 16, override_host.1);

        let size = u32::try_from(bytes.len()).unwrap();
        write_u32(&mut bytes, 4, size);
        bytes
    }

    #[test]
    fn parses_v6_schema_and_resolves_default_host() {
        let schema = ApiSetSchemaV6::parse(&sample_schema()).unwrap();
        assert_eq!(schema.contract_count(), 1);
        assert_eq!(
            schema.resolve_contract("API-MS-WIN-CORE-FILE-L1-2-0.DLL", None),
            Ok("kernelbase.dll")
        );
    }

    #[test]
    fn prefers_importer_specific_mapping_then_falls_back_to_default() {
        let schema = ApiSetSchemaV6::parse(&sample_schema()).unwrap();
        assert_eq!(
            schema.resolve_contract(
                "api-ms-win-core-file-l1-2-0.dll",
                Some(r"C:\Apps\SPECIAL.DLL")
            ),
            Ok("special-file-host.dll")
        );
        assert_eq!(
            schema.resolve_contract("api-ms-win-core-file-l1-2-0", Some("other-app.exe")),
            Ok("kernelbase.dll")
        );
    }

    #[test]
    fn distinguishes_non_contract_unknown_contract_and_missing_default() {
        let schema = ApiSetSchemaV6::parse(&sample_schema()).unwrap();
        assert_eq!(
            schema.resolve_contract("kernel32.dll", None),
            Err(ApiSetResolveError::NotApiSetContract)
        );
        assert_eq!(
            schema.resolve_contract("api-ms-win-absent-l1-1-0.dll", None),
            Err(ApiSetResolveError::ContractNotFound)
        );

        let mut no_default = sample_schema();
        let value_offset = HEADER_SIZE + ENTRY_SIZE + HASH_SIZE;
        let (importer, length) = append_utf16(&mut no_default, "other.dll");
        write_u32(&mut no_default, value_offset + 4, importer);
        write_u32(&mut no_default, value_offset + 8, length);
        let size = u32::try_from(no_default.len()).unwrap();
        write_u32(&mut no_default, 4, size);
        let schema = ApiSetSchemaV6::parse(&no_default).unwrap();
        assert_eq!(
            schema.resolve_contract("api-ms-win-core-file-l1-2-0", None),
            Err(ApiSetResolveError::HostMappingNotFound)
        );
    }

    #[test]
    fn rejects_unsupported_version_truncated_header_and_bad_size() {
        let mut bytes = sample_schema();
        write_u32(&mut bytes, 0, 4);
        assert_eq!(
            ApiSetSchemaV6::parse(&bytes),
            Err(ApiSetSchemaError::UnsupportedVersion(4))
        );
        assert_eq!(
            ApiSetSchemaV6::parse(&[0u8; HEADER_SIZE - 1]),
            Err(ApiSetSchemaError::TruncatedHeader)
        );
        let mut bytes = sample_schema();
        write_u32(&mut bytes, 4, u32::MAX);
        assert_eq!(
            ApiSetSchemaV6::parse(&bytes),
            Err(ApiSetSchemaError::InvalidDeclaredSize)
        );
    }

    #[test]
    fn rejects_out_of_bounds_offsets_and_unaligned_utf16() {
        let mut bytes = sample_schema();
        write_u32(&mut bytes, 16, u32::MAX - 7);
        assert_eq!(
            ApiSetSchemaV6::parse(&bytes),
            Err(ApiSetSchemaError::InvalidRange("namespace entries"))
        );
        let mut bytes = sample_schema();
        let name_offset = read_u32(&bytes, HEADER_SIZE + 4, "test").unwrap();
        write_u32(&mut bytes, HEADER_SIZE + 4, name_offset + 1);
        assert_eq!(
            ApiSetSchemaV6::parse(&bytes),
            Err(ApiSetSchemaError::InvalidStringLength("contract name"))
        );
    }

    #[test]
    fn rejects_bad_hash_indexes_and_invalid_utf16() {
        let mut bytes = sample_schema();
        let hash = HEADER_SIZE + ENTRY_SIZE;
        write_u32(&mut bytes, hash + 4, 1);
        assert_eq!(
            ApiSetSchemaV6::parse(&bytes),
            Err(ApiSetSchemaError::InvalidHashIndex)
        );

        let mut bytes = sample_schema();
        let name_offset = read_u32(&bytes, HEADER_SIZE + 4, "test").unwrap() as usize;
        bytes[name_offset] = 0;
        bytes[name_offset + 1] = 0xd8;
        assert_eq!(
            ApiSetSchemaV6::parse(&bytes),
            Err(ApiSetSchemaError::InvalidUtf16("contract name"))
        );
    }

    #[test]
    fn rejects_duplicate_default_hosts_and_path_like_host_names() {
        let mut bytes = sample_schema();
        let values = HEADER_SIZE + ENTRY_SIZE + HASH_SIZE;
        write_u32(&mut bytes, values + VALUE_SIZE + 8, 0);
        assert_eq!(
            ApiSetSchemaV6::parse(&bytes),
            Err(ApiSetSchemaError::DuplicateImporter)
        );

        let mut bytes = sample_schema();
        let bad_host = "C:\\evil.dll"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let offset = u32::try_from(bytes.len()).unwrap();
        bytes.extend_from_slice(&bad_host);
        write_u32(&mut bytes, values + 12, offset);
        write_u32(&mut bytes, values + 16, bad_host.len() as u32);
        let size = u32::try_from(bytes.len()).unwrap();
        write_u32(&mut bytes, 4, size);
        assert_eq!(
            ApiSetSchemaV6::parse(&bytes),
            Err(ApiSetSchemaError::InvalidModuleName("host"))
        );
    }
}
