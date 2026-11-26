import tempfile
import unittest
from pathlib import Path

from nexaos_preferences import DEFAULT_PREFERENCES, PreferencesError, load_preferences, save_preferences, validate_preferences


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


if __name__ == '__main__':
    unittest.main()
