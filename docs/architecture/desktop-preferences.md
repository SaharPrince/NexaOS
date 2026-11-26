# Desktop preferences model

The desktop-shell crate now contains a bounded, versioned user-preferences model for the future NexaOS settings experience. It covers theme mode, accent color, optional user wallpaper path, panel edge and icon sizing, taskbar labels, window focus/snap/animation behavior, accessibility contrast/motion/text scaling, and safe file-manager defaults.

The parser rejects oversized JSON, unknown fields, unsupported schema versions, invalid color values, unsafe wallpaper paths, and out-of-range UI sizing. Defaults preserve conventional click-to-focus behavior, confirm-before-delete, and standard text scaling.

This model does not yet apply settings to LXQt or another desktop session, write configuration files, change system-wide settings, or alter security services. Wallpaper paths must be resolved against a user-owned media directory by the future settings service; a validated relative path is not filesystem authorization.
