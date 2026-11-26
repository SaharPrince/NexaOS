# Desktop preferences model

The desktop-shell crate now contains a bounded, versioned user-preferences model for the future NexaOS settings experience. It covers theme mode, accent color, optional user wallpaper path, panel edge and icon sizing, taskbar labels, window focus/snap/animation behavior, accessibility contrast/motion/text scaling, and safe file-manager defaults.

The parser rejects oversized JSON, unknown fields, unsupported schema versions, invalid color values, unsafe wallpaper paths, and out-of-range UI sizing. Defaults preserve conventional click-to-focus behavior, confirm-before-delete, and standard text scaling.

The first Python desktop integration now persists a deliberately smaller, separate NexaOS Welcome preference set: theme (dark/light/system fallback), a fixed accent palette, 90-125% text scaling, and a reduced-motion preference flag. It validates exact keys and types, limits the JSON file to 16 KiB, rejects a symbolic-link preferences file, writes with mode 0600, and replaces the file atomically. The dialog styles the NexaOS Welcome application only; it does not apply these settings to all LXQt applications, the panel, compositor, or system services. The reduced-motion flag is persisted but does not yet change compositor animation settings.

The Rust model remains a broader future desktop-settings contract. The Python integration is not yet connected to that Rust schema, and does not apply panel, window-manager, file-manager, wallpaper, or system-wide preferences. Wallpaper paths must be resolved against a user-owned media directory by the future settings service; a validated relative path is not filesystem authorization.
