import os
import tempfile
import unittest
from pathlib import Path

from nexaos_preferences import DEFAULT_PREFERENCES, PreferencesError, apply_lxqt_preferences, load_preferences, save_preferences, to_desktop_shell_preferences, validate_preferences


class PreferencesStorageTests(unittest.TestCase):
    def test_defaults_when_file_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(load_preferences(Path(directory)), DEFAULT_PREFERENCES)

    def test_atomic_round_trip_and_private_file_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            expected = dict(DEFAULT_PREFERENCES, theme='Light', accent='Teal', text_scale=115, reduce_motion=True)
            path = save_preferences(expected, Path(directory))
            self.assertEqual(load_preferences(Path(directory)), expected)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_unknown_fields_and_invalid_values_are_rejected(self):
        with self.assertRaises(PreferencesError):
            validate_preferences(dict(DEFAULT_PREFERENCES, extra=True))
        with self.assertRaises(PreferencesError):
            validate_preferences(dict(DEFAULT_PREFERENCES, text_scale=130))
        with self.assertRaises(PreferencesError):
            validate_preferences(dict(DEFAULT_PREFERENCES, reduce_motion=1))
        with self.assertRaises(PreferencesError):
            validate_preferences(dict(DEFAULT_PREFERENCES, accent=[]))
        with self.assertRaises(PreferencesError):
            validate_preferences(dict(DEFAULT_PREFERENCES, theme=[]))

    def test_corrupt_and_oversized_files_fall_back_to_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'preferences.json'
            path.write_text('{broken', encoding='utf-8')
            self.assertEqual(load_preferences(Path(directory)), DEFAULT_PREFERENCES)
            path.write_bytes(b'x' * 17000)
            self.assertEqual(load_preferences(Path(directory)), DEFAULT_PREFERENCES)

    def test_symbolic_link_is_not_loaded_or_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'target.json'
            target.write_text('{}', encoding='utf-8')
            (root / 'preferences.json').symlink_to(target)
            self.assertEqual(load_preferences(root), DEFAULT_PREFERENCES)
            with self.assertRaises(PreferencesError):
                save_preferences(DEFAULT_PREFERENCES, root)

    def test_symlinked_parent_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / 'real'
            real.mkdir()
            linked = root / 'linked'
            linked.symlink_to(real, target_is_directory=True)
            with self.assertRaises(PreferencesError):
                save_preferences(DEFAULT_PREFERENCES, linked)
            self.assertFalse((real / 'preferences.json').exists())

    def test_non_regular_preferences_path_is_rejected_without_blocking(self):
        if not hasattr(os, 'mkfifo'):
            self.skipTest('FIFO creation is unavailable on this platform')
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / 'preferences.json'
            os.mkfifo(fifo)
            self.assertEqual(load_preferences(Path(directory)), DEFAULT_PREFERENCES)

    def test_rust_desktop_shell_contract_translation_preserves_welcome_choices(self):
        selected = dict(DEFAULT_PREFERENCES, theme='Light', accent='Teal', text_scale=115,
                        reduce_motion=True, panel_position='Left',
                        file_manager_show_hidden=True, file_manager_confirm_delete=False,
                        file_manager_sort_order='descending')
        translated = to_desktop_shell_preferences(selected)
        self.assertEqual(translated['schema_version'], 1)
        self.assertEqual(translated['appearance']['theme'], 'light')
        self.assertEqual(translated['appearance']['accent_color'], '#168C83')
        self.assertEqual(translated['panel']['edge'], 'left')
        self.assertFalse(translated['windows']['animations'])
        self.assertEqual(translated['accessibility']['text_scale_percent'], 115)
        self.assertTrue(translated['file_manager']['show_hidden_files'])
        self.assertFalse(translated['file_manager']['confirm_before_delete'])
        self.assertEqual(translated['file_manager']['sort_order'], 'name')
        self.assertEqual(translated['file_manager']['sort_direction'], 'descending')

    def test_v1_preferences_migrate_without_losing_existing_choices(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'preferences.json'
            path.write_text('{"schema_version": 1, "theme": "Light", "accent": "Teal", "text_scale": 115, "reduce_motion": true}', encoding='utf-8')
            migrated = load_preferences(Path(directory))
            self.assertEqual(migrated['schema_version'], 2)
            self.assertEqual(migrated['theme'], 'Light')
            self.assertEqual(migrated['accent'], 'Teal')
            self.assertEqual(migrated['panel_position'], 'Bottom')

    def test_lxqt_settings_update_panel_and_file_manager_without_losing_other_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            panel = root / 'lxqt' / 'panel.conf'
            panel.parent.mkdir(parents=True)
            panel.write_text('panels=panel1\n\n[panel1]\nplugins=taskbar,volume\nposition=Bottom\n', encoding='utf-8')
            manager = root / 'pcmanfm-qt' / 'lxqt' / 'settings.conf'
            manager.parent.mkdir(parents=True)
            manager.write_text('[Behavior]\nConfirmDelete=true\n\n[Desktop]\nShowHidden=false\n\n[FolderView]\nShowHidden=false\nSortOrder=ascending\nSortColumn=name\n', encoding='utf-8')
            selected = dict(DEFAULT_PREFERENCES, panel_position='Top', file_manager_show_hidden=True, file_manager_confirm_delete=False, file_manager_sort_order='descending')
            apply_lxqt_preferences(selected, root)
            panel_text = panel.read_text(encoding='utf-8')
            manager_text = manager.read_text(encoding='utf-8')
            self.assertIn('panels = panel1', panel_text)
            self.assertIn('position = Top', panel_text)
            self.assertIn('plugins = taskbar,volume', panel_text)
            self.assertIn('ConfirmDelete = false', manager_text)
            self.assertIn('ShowHidden = true', manager_text)
            self.assertIn('SortOrder = descending', manager_text)
            self.assertIn('SortColumn = name', manager_text)

    def test_lxqt_apply_refuses_symbolic_link_panel_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            panel_dir = root / 'lxqt'
            panel_dir.mkdir()
            target = panel_dir / 'target.conf'
            target.write_text('panels=panel1\n\n[panel1]\nposition=Bottom\n', encoding='utf-8')
            (panel_dir / 'panel.conf').symlink_to(target)
            manager = root / 'pcmanfm-qt' / 'lxqt' / 'settings.conf'
            manager.parent.mkdir(parents=True)
            manager.write_text('[Behavior]\nConfirmDelete=true\n', encoding='utf-8')
            with self.assertRaises(PreferencesError):
                apply_lxqt_preferences(DEFAULT_PREFERENCES, root)

if __name__ == '__main__':
    unittest.main()
