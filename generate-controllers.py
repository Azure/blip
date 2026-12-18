"""Bundle controller templates and ordered Lua sources supplied by controllers.mk."""

import argparse
import re
from pathlib import Path

from generated import CONTROLLER_HEADER, sync


def lua(path):
    # Indent nonempty lines only. Preserve blank lines and all original bytes.
    return re.sub(rb'^(?=.)', b'    ', path.read_bytes(), flags=re.M)


def bundle(output, *libs):
    template = Path('controllers') / f'{output.stem}.yaml.in'
    script = Path('controllers') / f'{output.stem}.lua'
    body = template.read_bytes()
    if not body.endswith(b'  script: |\n'):
        raise ValueError(f'{template} must end with "  script: |" and a newline')
    header = CONTROLLER_HEADER + f'{template.name} and {script}, then run make controllers.\n'.encode()
    parts = [header, body]
    for lib in libs:
        parts.extend([f'    do -- {lib}\n'.encode(), lua(lib), b'    end\n'])
    return b''.join([*parts, lua(script)])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('directory', type=Path)
    parser.add_argument('--bundle', type=Path, nargs='+', action='append', default=[])
    args = parser.parse_args()
    files = {path: bundle(path, *libs) for path, *libs in args.bundle}
    sync(args.directory, files, '*.yaml', CONTROLLER_HEADER, args.check)
