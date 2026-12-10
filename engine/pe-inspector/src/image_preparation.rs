use crate::{
    allocate_image_buffer, apply_base_relocations, bind_image_imports, inspect,
    plan_base_relocations, plan_image_layout, populate_image_buffer, resolve_imports,
    resolve_imports_with_api_sets, validate_iat_patch_plan, ApiSetSchemaV6, ExportCatalogue,
    IatBindingError, IatBindingLimits, IatPatchPlan,
    IatPatchPlanError, IatPatchPlanLimits, ImageAllocationError, ImageAllocator, ImageBuffer,
    ImageLayoutError, ImageLayoutLimits, ImportResolutionError, ImportResolutionLimits,
    LoadedModule, PeError, RelocationApplyError, RelocationPlanError, RelocationPlanLimits,
};
use std::fmt;

/// Identifies the preparation stage that rejected an input or intermediate result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImagePreparationStage {
    Inspect,
    Layout,
    Allocate,
    Populate,
    ResolveImports,
    ValidateImports,
    PlanRelocations,
    ApplyRelocations,
}

/// Original typed error returned by the stage that rejected preparation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImagePreparationCause {
    Pe(PeError),
    Layout(ImageLayoutError),
    ImportResolution(ImportResolutionError),
    IatValidation(IatPatchPlanError),
    Allocation(ImageAllocationError),
    RelocationPlanning(RelocationPlanError),
    RelocationApplication(RelocationApplyError),
}

impl fmt::Display for ImagePreparationCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pe(error) => fmt::Display::fmt(error, f),
            Self::Layout(error) => fmt::Display::fmt(error, f),
            Self::ImportResolution(error) => fmt::Display::fmt(error, f),
            Self::IatValidation(error) => fmt::Display::fmt(error, f),
            Self::Allocation(error) => fmt::Display::fmt(error, f),
            Self::RelocationPlanning(error) => fmt::Display::fmt(error, f),
            Self::RelocationApplication(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for ImagePreparationCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pe(error) => Some(error),
            Self::Layout(error) => Some(error),
            Self::ImportResolution(error) => Some(error),
            Self::IatValidation(error) => Some(error),
            Self::Allocation(error) => Some(error),
            Self::RelocationPlanning(error) => Some(error),
            Self::RelocationApplication(error) => Some(error),
        }
    }
}

/// Failure from one bounded image-preparation stage.
///
/// Both the orchestration stage and the original subsystem error are retained,
/// so callers can branch on structured failure categories without parsing text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePreparationError {
    pub stage: ImagePreparationStage,
    pub cause: ImagePreparationCause,
}

impl fmt::Display for ImagePreparationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "image preparation failed during {:?}: {}",
            self.stage, self.cause
        )
    }
}

impl std::error::Error for ImagePreparationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

fn stage_error(
    stage: ImagePreparationStage,
    cause: ImagePreparationCause,
) -> ImagePreparationError {
    ImagePreparationError { stage, cause }
}

/// Explicit inputs and resource budgets for preparing one PE32 x86 or PE32+ AMD64 image.
///
/// The input bytes are borrowed and are parsed and populated from this same
/// immutable slice. The export catalogue is caller-owned and is never
/// populated by host DLL discovery.
pub struct ImagePreparationRequest<'a> {
    pub input: &'a [u8],
    /// Importing executable/module name used for importer-specific API-set host selection.
    pub importing_module: Option<&'a str>,
    /// Caller-supplied API Set namespace schema. None uses ordinary DLL import names.
    pub api_set_schema: Option<&'a ApiSetSchemaV6>,
    pub requested_image_base: u64,
    pub layout_limits: ImageLayoutLimits,
    pub max_image_size: u64,
    pub export_catalogue: &'a ExportCatalogue,
    pub import_limits: ImportResolutionLimits,
    pub iat_limits: IatPatchPlanLimits,
    pub relocation_limits: RelocationPlanLimits,
}

/// Fully prepared, still non-executable image data.
///
/// The image buffer is private and is exposed through a read-only slice.
/// Import targets remain symbolic until bind_imports receives explicit
/// caller-verified module bases; binding never marks this buffer executable.
#[derive(Debug)]
pub struct PreparedImage {
    image: ImageBuffer,
    image_size: u64,
    preferred_image_base: u64,
    requested_image_base: u64,
    iat_patch_plan: IatPatchPlan,
}

impl PreparedImage {
    pub fn image_bytes(&self) -> &[u8] {
        self.image.as_slice()
    }

    pub fn image_size(&self) -> u64 {
        self.image_size
    }

    pub fn preferred_image_base(&self) -> u64 {
        self.preferred_image_base
    }

    pub fn requested_image_base(&self) -> u64 {
        self.requested_image_base
    }

    /// Borrow the validated symbolic IAT plan without allowing callers to
    /// mutate it after preparation.
    pub fn iat_patch_plan(&self) -> &IatPatchPlan {
        &self.iat_patch_plan
    }

    /// Bind the prepared image's imports using the actual module bases supplied
    /// by the caller after those dependencies have been loaded and validated.
    /// The write is failure-atomic and does not make the image executable.
    pub fn bind_imports(
        &mut self,
        loaded_modules: &[LoadedModule],
        limits: IatBindingLimits,
    ) -> Result<(), IatBindingError> {
        bind_image_imports(
            &mut self.image,
            &self.iat_patch_plan,
            loaded_modules,
            limits,
        )
    }

    pub fn len(&self) -> usize {
        self.image.len()
    }

    pub fn is_empty(&self) -> bool {
        self.image.is_empty()
    }
}

/// Construct a bounded, non-executable PE32 x86 or PE32+ AMD64 image as one
/// failure-atomic operation. No partially populated image escapes if any stage fails.
pub fn prepare_image(
    request: ImagePreparationRequest<'_>,
    allocator: &mut impl ImageAllocator,
) -> Result<PreparedImage, ImagePreparationError> {
    let report = inspect(request.input).map_err(|error| {
        stage_error(
            ImagePreparationStage::Inspect,
            ImagePreparationCause::Pe(error),
        )
    })?;

    let layout = plan_image_layout(
        &report,
        u64::try_from(request.input.len()).unwrap_or(u64::MAX),
        request.layout_limits,
    )
    .map_err(|error: ImageLayoutError| {
        stage_error(
            ImagePreparationStage::Layout,
            ImagePreparationCause::Layout(error),
        )
    })?;

    // Resolve and validate imports before allocating the image. These stages
    // depend only on parsed metadata, the caller-owned catalogue, and the
    // planned image size, so invalid imports must not consume image memory.
    let imports = if let Some(api_sets) = request.api_set_schema {
        resolve_imports_with_api_sets(
            request.importing_module.unwrap_or(""),
            &report.import_metadata,
            request.export_catalogue,
            api_sets,
            request.import_limits,
        )
    } else {
        resolve_imports(
            &report.import_metadata,
            request.export_catalogue,
            request.import_limits,
        )
    }
    .map_err(|error| {
        stage_error(
            ImagePreparationStage::ResolveImports,
            ImagePreparationCause::ImportResolution(error),
        )
    })?;

    let iat_patch_plan = validate_iat_patch_plan(&imports, layout.image_size, request.iat_limits)
        .map_err(|error| {
        stage_error(
            ImagePreparationStage::ValidateImports,
            ImagePreparationCause::IatValidation(error),
        )
    })?;

    let image = allocate_image_buffer(&layout, request.max_image_size, allocator).map_err(
        |error: ImageAllocationError| {
            stage_error(
                ImagePreparationStage::Allocate,
                ImagePreparationCause::Allocation(error),
            )
        },
    )?;

    let mut image = populate_image_buffer(&layout, request.input, image).map_err(
        |error: ImageAllocationError| {
            stage_error(
                ImagePreparationStage::Populate,
                ImagePreparationCause::Allocation(error),
            )
        },
    )?;

    let relocation_plan = plan_base_relocations(
        &report.format,
        report.machine_raw,
        report.image_base,
        request.requested_image_base,
        layout.image_size,
        report.relocation_metadata.as_ref(),
        image.as_slice(),
        request.relocation_limits,
    )
    .map_err(|error| {
        stage_error(
            ImagePreparationStage::PlanRelocations,
            ImagePreparationCause::RelocationPlanning(error),
        )
    })?;

    apply_base_relocations(&mut image, &relocation_plan).map_err(
        |error: RelocationApplyError| {
            stage_error(
                ImagePreparationStage::ApplyRelocations,
                ImagePreparationCause::RelocationApplication(error),
            )
        },
    )?;

    Ok(PreparedImage {
        image,
        image_size: layout.image_size,
        preferred_image_base: report.image_base,
        requested_image_base: request.requested_image_base,
        iat_patch_plan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ExportCatalogueLimits, ExportFunctionSlot, ExportModule, ExportNameAssociation,
        ParsedExportDirectory, SystemImageAllocator,
    };

    fn pe32() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&0x014cu16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xe0u16.to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 28..optional + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
        bytes[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes());
        let section = optional + 0xe0;
        bytes[section..section + 5].copy_from_slice(b".text");
        bytes[section + 8..section + 12].copy_from_slice(&0x100u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[0x300..0x400].fill(0xA5);
        bytes
    }

    fn pe32_with_one_highlow_relocation() -> Vec<u8> {
        let mut bytes = pe32();
        let relocation_dir = 0x98 + 96 + 5 * 8;
        bytes[relocation_dir..relocation_dir + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[relocation_dir + 4..relocation_dir + 8].copy_from_slice(&10u32.to_le_bytes());
        bytes[0x280..0x284].copy_from_slice(&0x0040_1234u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[0x304..0x308].copy_from_slice(&10u32.to_le_bytes());
        bytes[0x308..0x30a].copy_from_slice(&0x3080u16.to_le_bytes());
        bytes
    }

    fn pe32_with_one_import_and_highlow_relocation() -> Vec<u8> {
        let mut bytes = pe32_with_one_highlow_relocation();
        let import_dir = 0x98 + 96 + 8;
        bytes[import_dir..import_dir + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[import_dir + 4..import_dir + 8].copy_from_slice(&40u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&0x1040u32.to_le_bytes());
        bytes[0x20c..0x210].copy_from_slice(&0x1030u32.to_le_bytes());
        bytes[0x210..0x214].copy_from_slice(&0x1050u32.to_le_bytes());
        bytes[0x230..0x23d].copy_from_slice(b"KERNEL32.dll\\0");
        bytes[0x240..0x244].copy_from_slice(&0x1060u32.to_le_bytes());
        bytes[0x244..0x248].copy_from_slice(&0u32.to_le_bytes());
        bytes[0x260..0x26d].copy_from_slice(&[
            0, 0, b'E', b'x', b'i', b't', b'P', b'r', b'o', b'c', b'e', b's', b's',
        ]);
        bytes[0x26d] = 0;
        bytes
    }

    fn pe64() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 24..optional + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        let section = optional + 0xf0;
        bytes[section..section + 5].copy_from_slice(b".text");
        bytes[section + 8..section + 12].copy_from_slice(&0x100u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[0x300..0x400].fill(0xA5);
        bytes
    }

    fn pe64_with_one_import() -> Vec<u8> {
        let mut bytes = pe64();
        // The import metadata occupies the second half of the mapped section.
        bytes[0x190..0x194].copy_from_slice(&0x200u32.to_le_bytes());
        let import_dir = 0x98 + 112 + 8;
        bytes[import_dir..import_dir + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[import_dir + 4..import_dir + 8].copy_from_slice(&40u32.to_le_bytes());

        // IMAGE_IMPORT_DESCRIPTOR followed by its all-zero terminator.
        bytes[0x200..0x204].copy_from_slice(&0x1040u32.to_le_bytes());
        bytes[0x20c..0x210].copy_from_slice(&0x1030u32.to_le_bytes());
        bytes[0x210..0x214].copy_from_slice(&0x1050u32.to_le_bytes());
        bytes[0x230..0x23d].copy_from_slice(b"KERNEL32.dll\0");
        // IMAGE_THUNK_DATA64 and its null terminator.
        bytes[0x240..0x248].copy_from_slice(&0x1060u64.to_le_bytes());
        bytes[0x248..0x250].copy_from_slice(&0u64.to_le_bytes());
        // IMAGE_IMPORT_BY_NAME: hint followed by ExitProcess.
        bytes[0x260..0x26d].copy_from_slice(&[
            0, 0, b'E', b'x', b'i', b't', b'P', b'r', b'o', b'c', b'e', b's', b's',
        ]);
        bytes[0x26d] = 0;
        bytes
    }


    fn pe64_with_api_set_import() -> Vec<u8> {
        let mut bytes = pe64_with_one_import();
        bytes[0x20c..0x210].copy_from_slice(&0x1070u32.to_le_bytes());
        let contract_name = b"api-ms-win-core-file-l1-2-0.dll\0";
        bytes[0x270..0x270 + contract_name.len()].copy_from_slice(contract_name);
        bytes
    }

    fn api_set_schema_v6() -> ApiSetSchemaV6 {
        const HEADER: usize = 28;
        const ENTRY: usize = 24;
        const HASH: usize = 8;
        const VALUE: usize = 20;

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

        let mut bytes = vec![0u8; HEADER + ENTRY + HASH + VALUE];
        let contract = append_utf16(&mut bytes, "api-ms-win-core-file-l1-2-0");
        let host = append_utf16(&mut bytes, "kernelbase.dll");
        write_u32(&mut bytes, 0, 6);
        write_u32(&mut bytes, 12, 1);
        write_u32(&mut bytes, 16, HEADER as u32);
        write_u32(&mut bytes, 20, (HEADER + ENTRY) as u32);
        write_u32(&mut bytes, 24, 31);
        let entry = HEADER;
        write_u32(&mut bytes, entry + 4, contract.0);
        write_u32(&mut bytes, entry + 8, contract.1);
        write_u32(&mut bytes, entry + 12, contract.1);
        write_u32(&mut bytes, entry + 16, (HEADER + ENTRY + HASH) as u32);
        write_u32(&mut bytes, entry + 20, 1);
        write_u32(&mut bytes, HEADER + ENTRY + 4, 0);
        let value = HEADER + ENTRY + HASH;
        write_u32(&mut bytes, value + 12, host.0);
        write_u32(&mut bytes, value + 16, host.1);
        let size = u32::try_from(bytes.len()).unwrap();
        write_u32(&mut bytes, 4, size);
        ApiSetSchemaV6::parse(&bytes).unwrap()
    }

    fn pe64_with_one_dir64_relocation() -> Vec<u8> {
        let mut bytes = pe64();
        bytes[0x190..0x194].copy_from_slice(&0x200u32.to_le_bytes());
        let relocation_dir = 0x98 + 112 + 5 * 8;
        bytes[relocation_dir..relocation_dir + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[relocation_dir + 4..relocation_dir + 8].copy_from_slice(&10u32.to_le_bytes());

        // The target pointer is stored at RVA 0x1080 (file offset 0x280).
        bytes[0x280..0x288].copy_from_slice(&0x1_4000_1234u64.to_le_bytes());
        // One IMAGE_BASE_RELOCATION block with one DIR64 entry at offset 0x80.
        bytes[0x300..0x304].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[0x304..0x308].copy_from_slice(&10u32.to_le_bytes());
        bytes[0x308..0x30a].copy_from_slice(&0xa080u16.to_le_bytes());
        bytes
    }

    fn catalogue_with_host_module(name: &str) -> ExportCatalogue {
        ExportCatalogue::new(
            vec![ExportModule {
                name: name.into(),
                directory: ParsedExportDirectory {
                    module_name: Some(name.into()),
                    ordinal_base: 1,
                    functions: vec![ExportFunctionSlot {
                        ordinal: 1,
                        function_rva: Some(0x1234),
                        forwarder: None,
                    }],
                    names: vec![ExportNameAssociation {
                        name: "ExitProcess".into(),
                        function_index: 0,
                        ordinal: 1,
                    }],
                },
            }],
            ExportCatalogueLimits::default(),
        )
        .unwrap()
    }

    fn catalogue_with_exit_process() -> ExportCatalogue {
        catalogue_with_host_module("KERNEL32.dll")
    }

    fn request<'a>(
        input: &'a [u8],
        catalogue: &'a ExportCatalogue,
        requested_image_base: u64,
    ) -> ImagePreparationRequest<'a> {
        ImagePreparationRequest {
            input,
            importing_module: None,
            api_set_schema: None,
            requested_image_base,
            layout_limits: ImageLayoutLimits {
                max_image_size: 1024 * 1024,
                max_sections: 96,
            },
            max_image_size: 1024 * 1024,
            export_catalogue: catalogue,
            import_limits: ImportResolutionLimits::default(),
            iat_limits: IatPatchPlanLimits::default(),
            relocation_limits: RelocationPlanLimits::default(),
        }
    }

    #[test]
    fn prepares_non_executable_image_without_imports_or_relocations() {
        let input = pe64();
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = SystemImageAllocator;

        let prepared =
            prepare_image(request(&input, &catalogue, 0x140000000), &mut allocator).unwrap();

        assert_eq!(prepared.image_size, 0x2000);
        assert_eq!(prepared.preferred_image_base, 0x140000000);
        assert_eq!(prepared.requested_image_base, 0x140000000);
        assert!(prepared.iat_patch_plan.patches.is_empty());
        assert_eq!(&prepared.image_bytes()[..0x200], &input[..0x200]);
        assert_eq!(
            &prepared.image_bytes()[0x1000..0x1100],
            &input[0x200..0x300]
        );
        assert!(prepared.image_bytes()[0x1100..0x2000]
            .iter()
            .all(|byte| *byte == 0));
    }

    #[derive(Default)]
    struct CountingAllocator {
        calls: usize,
    }

    impl ImageAllocator for CountingAllocator {
        fn allocate(&mut self, size: usize) -> Result<Vec<u8>, ImageAllocationError> {
            self.calls += 1;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(size)
                .map_err(|_| ImageAllocationError::AllocationFailed)?;
            bytes.resize(size, 0);
            Ok(bytes)
        }
    }

    struct FailingAllocator {
        calls: usize,
    }

    impl ImageAllocator for FailingAllocator {
        fn allocate(&mut self, _size: usize) -> Result<Vec<u8>, ImageAllocationError> {
            self.calls += 1;
            Err(ImageAllocationError::AllocationFailed)
        }
    }

    #[test]
    fn allocator_failure_is_reported_without_returning_an_image() {
        let input = pe64();
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = FailingAllocator { calls: 0 };

        let error =
            prepare_image(request(&input, &catalogue, 0x140000000), &mut allocator).unwrap_err();

        assert_eq!(error.stage, ImagePreparationStage::Allocate);
        assert!(matches!(
            error.cause,
            ImagePreparationCause::Allocation(ImageAllocationError::AllocationFailed)
        ));
        assert!(std::error::Error::source(&error).is_some());
        assert_eq!(allocator.calls, 1);
    }

    #[test]
    fn malformed_input_is_rejected_before_image_allocation() {
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = CountingAllocator::default();

        let error = prepare_image(
            request(b"not a PE file", &catalogue, 0x140000000),
            &mut allocator,
        )
        .unwrap_err();

        assert_eq!(error.stage, ImagePreparationStage::Inspect);
        assert!(matches!(
            error.cause,
            ImagePreparationCause::Pe(PeError::Invalid(_))
        ));
        assert_eq!(allocator.calls, 0);
    }

    #[test]
    fn invalid_layout_is_rejected_before_image_allocation() {
        let input = pe64();
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = CountingAllocator::default();
        let mut preparation = request(&input, &catalogue, 0x140000000);
        preparation.layout_limits.max_sections = 0;

        let error = prepare_image(preparation, &mut allocator).unwrap_err();

        assert_eq!(error.stage, ImagePreparationStage::Layout);
        assert_eq!(allocator.calls, 0);
    }

    #[test]
    fn resolves_imports_from_the_supplied_catalogue_without_writing_the_iat() {
        let input = pe64_with_one_import();
        let catalogue = catalogue_with_exit_process();
        let mut allocator = CountingAllocator::default();

        let prepared =
            prepare_image(request(&input, &catalogue, 0x140000000), &mut allocator).unwrap();

        assert_eq!(allocator.calls, 1);
        assert_eq!(prepared.iat_patch_plan.patches.len(), 1);
        let patch = &prepared.iat_patch_plan.patches[0];
        assert_eq!(patch.import_library, "KERNEL32.dll");
        assert_eq!(
            patch.import_symbol,
            crate::ParsedImportSymbol::Name {
                name: "ExitProcess".into(),
                hint: 0,
            }
        );
        assert_eq!(patch.iat_rva, 0x1050);
        assert_eq!(patch.target_module, "KERNEL32.dll");
        assert_eq!(patch.export_ordinal, 1);
        assert_eq!(patch.function_rva, 0x1234);
        assert_eq!(patch.forwarder_hops, 0);

        // The IAT remains byte-for-byte as populated from the input file.
        assert_eq!(
            &prepared.image_bytes()[0x1050..0x1058],
            &input[0x250..0x258]
        );
    }

    #[test]
    fn image_preparation_resolves_api_set_imports_before_iat_binding() {
        let input = pe64_with_api_set_import();
        let catalogue = catalogue_with_host_module("kernelbase.dll");
        let api_sets = api_set_schema_v6();
        let mut allocator = CountingAllocator::default();
        let mut preparation = request(&input, &catalogue, 0x140000000);
        preparation.importing_module = Some("application.exe");
        preparation.api_set_schema = Some(&api_sets);

        let mut prepared = prepare_image(preparation, &mut allocator).unwrap();

        assert_eq!(allocator.calls, 1);
        assert_eq!(prepared.iat_patch_plan.patches.len(), 1);
        assert_eq!(
            prepared.iat_patch_plan.patches[0].import_library,
            "api-ms-win-core-file-l1-2-0.dll"
        );
        assert_eq!(
            prepared.iat_patch_plan.patches[0].target_module,
            "kernelbase.dll"
        );

        let modules = [LoadedModule {
            name: "KERNELBASE.dll".into(),
            base_address: 0x7ffb_0000_0000,
            image_size: 0x20000,
        }];
        prepared
            .bind_imports(&modules, IatBindingLimits::default())
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(prepared.image_bytes()[0x1050..0x1058].try_into().unwrap()),
            0x7ffb_0000_1234
        );
    }

    #[test]
    fn prepared_image_binds_iat_only_after_verified_modules_are_supplied() {
        let input = pe64_with_one_import();
        let catalogue = catalogue_with_exit_process();
        let mut allocator = CountingAllocator::default();
        let mut prepared =
            prepare_image(request(&input, &catalogue, 0x140000000), &mut allocator).unwrap();
        let modules = [crate::LoadedModule {
            name: "KERNEL32.dll".into(),
            base_address: 0x7ffb_0000_0000,
            image_size: 0x20000,
        }];

        prepared
            .bind_imports(&modules, crate::IatBindingLimits::default())
            .unwrap();

        assert_eq!(
            u64::from_le_bytes(prepared.image_bytes()[0x1050..0x1058].try_into().unwrap()),
            0x7ffb_0000_1234
        );
    }

    #[test]
    fn unresolved_import_is_rejected_before_image_allocation() {
        let input = pe64_with_one_import();
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = CountingAllocator::default();

        let error =
            prepare_image(request(&input, &catalogue, 0x140000000), &mut allocator).unwrap_err();

        assert_eq!(error.stage, ImagePreparationStage::ResolveImports);
        assert!(matches!(
            error.cause,
            ImagePreparationCause::ImportResolution(_)
        ));
        assert_eq!(allocator.calls, 0);
    }

    #[test]
    fn invalid_iat_plan_is_rejected_before_image_allocation() {
        let input = pe64_with_one_import();
        let catalogue = catalogue_with_exit_process();
        let mut allocator = CountingAllocator::default();
        let mut preparation = request(&input, &catalogue, 0x140000000);
        preparation.iat_limits.max_patches = 0;

        let error = prepare_image(preparation, &mut allocator).unwrap_err();

        assert_eq!(error.stage, ImagePreparationStage::ValidateImports);
        assert!(matches!(
            error.cause,
            ImagePreparationCause::IatValidation(_)
        ));
        assert_eq!(allocator.calls, 0);
    }

    #[test]
    fn prepares_and_rebases_pe32_x86_with_highlow_relocations() {
        let input = pe32_with_one_highlow_relocation();
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = CountingAllocator::default();

        let prepared =
            prepare_image(request(&input, &catalogue, 0x0050_0000), &mut allocator).unwrap();

        assert_eq!(allocator.calls, 1);
        assert_eq!(prepared.preferred_image_base, 0x0040_0000);
        assert_eq!(prepared.requested_image_base, 0x0050_0000);
        assert_eq!(
            u32::from_le_bytes(prepared.image_bytes()[0x1080..0x1084].try_into().unwrap()),
            0x0050_1234
        );
        assert_eq!(
            &prepared.image_bytes()[0x1084..0x1090],
            &input[0x284..0x290]
        );
    }

    #[test]
    fn pe32_preparation_resolves_imports_rebases_and_binds_four_byte_iat() {
        let input = pe32_with_one_import_and_highlow_relocation();
        let catalogue = catalogue_with_exit_process();
        let mut allocator = CountingAllocator::default();
        let mut prepared =
            prepare_image(request(&input, &catalogue, 0x0050_0000), &mut allocator).unwrap();

        assert_eq!(prepared.iat_patch_plan.patches.len(), 1);
        assert_eq!(prepared.iat_patch_plan.patches[0].pointer_width, 4);
        assert_eq!(prepared.iat_patch_plan.patches[0].iat_rva, 0x1050);
        assert_eq!(
            u32::from_le_bytes(prepared.image_bytes()[0x1080..0x1084].try_into().unwrap()),
            0x0050_1234
        );

        let modules = [LoadedModule {
            name: "KERNEL32.dll".into(),
            base_address: 0x7000_0000,
            image_size: 0x10000,
        }];
        prepared
            .bind_imports(&modules, IatBindingLimits::default())
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(prepared.image_bytes()[0x1050..0x1054].try_into().unwrap()),
            0x7000_1234
        );
    }

    #[test]
    fn applies_dir64_relocation_through_the_complete_preparation_pipeline() {
        let input = pe64_with_one_dir64_relocation();
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = CountingAllocator::default();

        let prepared =
            prepare_image(request(&input, &catalogue, 0x150000000), &mut allocator).unwrap();

        assert_eq!(allocator.calls, 1);
        assert_eq!(prepared.preferred_image_base, 0x140000000);
        assert_eq!(prepared.requested_image_base, 0x150000000);
        assert_eq!(
            u64::from_le_bytes(prepared.image_bytes()[0x1080..0x1088].try_into().unwrap()),
            0x1_5000_1234
        );
        // Relocation must not alter unrelated bytes in the prepared image.
        assert_eq!(
            &prepared.image_bytes()[0x1090..0x10a0],
            &input[0x290..0x2a0]
        );
    }

    #[test]
    fn unsupported_relocation_is_rejected_without_returning_an_image() {
        let mut input = pe64_with_one_dir64_relocation();
        // Change the relocation type from DIR64 (10) to unsupported HIGHLOW (3).
        input[0x308..0x30a].copy_from_slice(&0x3080u16.to_le_bytes());
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = CountingAllocator::default();

        let error =
            prepare_image(request(&input, &catalogue, 0x150000000), &mut allocator).unwrap_err();

        assert_eq!(error.stage, ImagePreparationStage::PlanRelocations);
        assert!(matches!(
            error.cause,
            ImagePreparationCause::RelocationPlanning(_)
        ));
        assert_eq!(allocator.calls, 1);
    }

    #[test]
    fn image_budget_is_rejected_before_calling_the_allocator() {
        let input = pe64();
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = CountingAllocator::default();
        let mut request = request(&input, &catalogue, 0x140000000);
        request.max_image_size = 0x1000;

        let error = prepare_image(request, &mut allocator).unwrap_err();

        assert_eq!(error.stage, ImagePreparationStage::Allocate);
        assert_eq!(allocator.calls, 0);
    }

    #[test]
    fn rebase_without_relocation_data_fails_without_returning_an_image() {
        let input = pe64();
        let catalogue = ExportCatalogue::new(Vec::new(), ExportCatalogueLimits::default()).unwrap();
        let mut allocator = CountingAllocator::default();

        let error =
            prepare_image(request(&input, &catalogue, 0x150000000), &mut allocator).unwrap_err();

        assert_eq!(error.stage, ImagePreparationStage::PlanRelocations);
        assert_eq!(allocator.calls, 1);
    }
}
