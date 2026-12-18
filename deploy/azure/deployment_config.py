"""Shared, literal repo-root deployment settings for the Azure CLIs."""
import re
import uuid


def flag(settings, key):
    value = settings.pop(key, 'false')
    if value not in ('true', 'false'):
        raise ValueError(f'{key.upper()} must be true or false')
    return value == 'true'


def deployment_settings(path):
    # Read literal settings, never source the file as shell or Make code.
    if not path.is_file():
        raise ValueError(f'missing {path}; copy .deploy.env.example to .deploy.env and set the target')
    settings = {}
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        key, sep, value = (part.strip() for part in line.partition('='))
        if not sep or not re.fullmatch('[A-Z][A-Z0-9_]*', key) or not value or key in settings:
            raise ValueError(f'{path}:{n}: expected a unique KEY=value')
        settings[key] = value
    for key in ('EXPECTED_TENANT', 'SUBSCRIPTION'):
        if not settings.get(key):
            raise ValueError(f'{path}: {key} is required')
        settings[key] = str(uuid.UUID(settings[key]))
    return settings
