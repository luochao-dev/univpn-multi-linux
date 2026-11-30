"""Create a source-only archive from an explicit allowlist (never runtime data)."""
from pathlib import Path
import tarfile

root = Path(__file__).resolve().parent.parent
output = root / 'dist/univpn-multi-linux-0.1.0-source.tar.gz'
output.parent.mkdir(exist_ok=True)
entries = ['LICENSE', 'README.md', 'THIRD_PARTY_NOTICES.md', 'VALIDATION.md', '.gitignore',
           'start.sh', 'licenses', 'web', 'tools', 'tests', 'univpn_multi_linux']
with tarfile.open(output, 'w:gz') as archive:
    for entry in entries:
        source = root / entry
        files = sorted(source.rglob('*')) if source.is_dir() else [source]
        for path in files:
            if path.is_file() and '__pycache__' not in path.parts and path.suffix not in ('.pyc', '.pyo'):
                archive.add(path, arcname='univpn-multi-linux/' + str(path.relative_to(root)), recursive=False)
print(output)
