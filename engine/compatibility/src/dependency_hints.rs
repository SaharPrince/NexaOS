//! Conservative hints derived from statically imported Windows DLL names.
//!
//! These are classification hints only. Imports do not prove that a runtime is
//! missing, that a DLL is loaded at runtime, or that an application is compatible.

use nexa_inspect::ImportLibrary;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyHint {
    /// Human-readable family label; deliberately not a claim of missing software.
    pub family: &'static str,
    /// Exact imported DLL names observed in the PE import table.
    pub libraries: Vec<String>,
    /// Explains the limits of static import inspection.
    pub note: &'static str,
}

const STATIC_IMPORT_NOTE: &str =
    "Static import hint only; this does not prove a missing dependency or runtime compatibility.";

fn versioned_dll(name: &str, prefix: &str) -> bool {
    name.starts_with(prefix)
        && name.ends_with(".dll")
        && name[prefix.len()..]
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_digit())
}

fn classify_library(name: &str) -> Option<&'static str> {
    let normalized = name.to_ascii_lowercase();

    if normalized == "ucrtbase.dll" || normalized.starts_with("api-ms-win-crt-") {
        return Some("Universal C Runtime");
    }
    if versioned_dll(&normalized, "msvcr")
        || versioned_dll(&normalized, "msvcp")
        || versioned_dll(&normalized, "vcruntime")
        || versioned_dll(&normalized, "concrt")
    {
        return Some("Visual C++ Runtime");
    }
    if matches!(
        normalized.as_str(),
        "mscoree.dll"
            | "clr.dll"
            | "mscorwks.dll"
            | "coreclr.dll"
            | "hostfxr.dll"
            | "hostpolicy.dll"
    ) {
        return Some(".NET runtime bootstrap");
    }
    if versioned_dll(&normalized, "d3d")
        || versioned_dll(&normalized, "d3dcompiler_")
        || versioned_dll(&normalized, "d3dx")
        || matches!(normalized.as_str(), "dxgi.dll" | "dxcore.dll")
    {
        return Some("Direct3D / DXGI graphics");
    }
    if versioned_dll(&normalized, "xinput")
        || normalized == "xinputuap.dll"
        || versioned_dll(&normalized, "xaudio")
        || versioned_dll(&normalized, "xactengine")
        || matches!(normalized.as_str(), "dinput8.dll" | "dsound.dll")
    {
        return Some("DirectX input / audio");
    }
    if matches!(
        normalized.as_str(),
        "mf.dll"
            | "mfplat.dll"
            | "mfreadwrite.dll"
            | "mfsensorgroup.dll"
            | "quartz.dll"
            | "amstream.dll"
    ) {
        return Some("Windows multimedia");
    }
    if matches!(
        normalized.as_str(),
        "ole32.dll"
            | "oleaut32.dll"
            | "shell32.dll"
            | "shlwapi.dll"
            | "comctl32.dll"
            | "comdlg32.dll"
    ) {
        return Some("COM / shell integration");
    }
    if matches!(
        normalized.as_str(),
        "kernel32.dll"
            | "kernelbase.dll"
            | "ntdll.dll"
            | "user32.dll"
            | "gdi32.dll"
            | "advapi32.dll"
            | "ws2_32.dll"
            | "wininet.dll"
            | "winhttp.dll"
            | "bcrypt.dll"
            | "crypt32.dll"
            | "secur32.dll"
    ) {
        return Some("Windows core APIs");
    }

    None
}

/// Group known DLL imports into conservative, informational compatibility hints.
pub fn classify_import_hints(imports: &[ImportLibrary]) -> Vec<DependencyHint> {
    let mut grouped: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();

    for library in imports {
        if let Some(family) = classify_library(&library.name) {
            let entries = grouped.entry(family).or_default();
            if !entries
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&library.name))
            {
                entries.push(library.name.clone());
            }
        }
    }

    grouped
        .into_iter()
        .map(|(family, libraries)| DependencyHint {
            family,
            libraries,
            note: STATIC_IMPORT_NOTE,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexa_inspect::ImportLibrary;

    fn library(name: &str) -> ImportLibrary {
        ImportLibrary {
            name: name.into(),
            symbols: Vec::new(),
        }
    }

    #[test]
    fn classifies_runtime_graphics_and_dotnet_imports_without_claiming_missing_dependencies() {
        let hints = classify_import_hints(&[
            library("MSVCP140.dll"),
            library("ucrtbase.dll"),
            library("d3d11.dll"),
            library("MSCOREE.DLL"),
        ]);

        assert_eq!(hints.len(), 4);
        assert!(hints.iter().any(|hint| hint.family == "Visual C++ Runtime"));
        assert!(hints
            .iter()
            .any(|hint| hint.family == "Universal C Runtime"));
        assert!(hints
            .iter()
            .any(|hint| hint.family == "Direct3D / DXGI graphics"));
        assert!(hints
            .iter()
            .any(|hint| hint.family == ".NET runtime bootstrap"));
        assert!(hints
            .iter()
            .all(|hint| hint.note.contains("does not prove")));
    }

    #[test]
    fn ignores_unknown_imports_and_deduplicates_case_insensitively() {
        let hints = classify_import_hints(&[
            library("KERNEL32.dll"),
            library("kernel32.DLL"),
            library("vendor-custom.dll"),
        ]);

        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].family, "Windows core APIs");
        assert_eq!(hints[0].libraries, vec!["KERNEL32.dll"]);
    }

    #[test]
    fn does_not_misclassify_similarly_named_unrelated_dlls() {
        let hints = classify_import_hints(&[
            library("d3d-helper.dll"),
            library("msvcr-not-a-runtime.txt"),
            library("xinput-custom.dll"),
        ]);

        assert!(hints.is_empty());

        let known =
            classify_import_hints(&[library("d3dcompiler_47.dll"), library("xinput1_4.dll")]);
        assert_eq!(known.len(), 2);
        assert!(known
            .iter()
            .any(|hint| hint.family == "Direct3D / DXGI graphics"));
        assert!(known
            .iter()
            .any(|hint| hint.family == "DirectX input / audio"));
    }
}
