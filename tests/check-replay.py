"""M3 replay controls using real Rust references and disposable run folders."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'feasibility/rattle'))
import replay


PERCENT = '''
fn main() {
    for x in 0u8..=255 {
        let result: Result<u8, u8> = if x <= 100 { Ok(x) } else { Err(x) };
        println!("{x},{result:?}");
    }
}
'''


class Replay(unittest.TestCase):
    def test_checked_percent(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            replay.record('checked_percent', folder)
            binary = folder / 'candidate'

            def compare(source):
                subprocess.run(['rustc', '--edition=2024', '-', '-o', binary],
                               input=source, text=True, check=True, timeout=30)
                return replay.compare('checked_percent', folder, binary,
                                      sha256(binary.read_bytes()).hexdigest())

            self.assertEqual(compare(PERCENT)['public_cases'], 256)
            for wrong in ('Ok(255)', 'Err(254)'):
                with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'row 255:'):
                    compare(PERCENT.replace('Err(x)', f'if x == 255 {{ {wrong} }} else {{ Err(x) }}'))

    def test_holdout_retired_across_runs(self):
        with TemporaryDirectory() as tmp, patch.object(replay, 'token_bytes', return_value=bytes(32)):
            retired = Path(tmp) / 'retired'
            retired.mkdir()

            def attempt(name):
                folder = Path(tmp) / name
                folder.mkdir()
                record = replay.record('count_nonzero', folder)
                return replay.compare('count_nonzero', folder, folder / 'reference',
                                      record['reference_sha256'], retired=retired)

            self.assertEqual(attempt('first')['private_cases'], 32)
            with self.assertRaisesRegex(ValueError, 'reused holdout'):
                attempt('second')


if __name__ == '__main__':
    unittest.main()
