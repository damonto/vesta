"""Access a stopped test card with a Vesta binary built with fixture-tools."""
import subprocess


def run(vesta, card, action, *arguments):
    def field(value):
        if value == '-':
            return None
        if value.startswith('i'):
            return int(value[1:])
        if value.startswith('x'):
            return bytes.fromhex(value[1:])
        raise ValueError(f'unexpected fixture field {value!r}')

    output = subprocess.check_output([vesta, 'card-fixture', card, action, *arguments], text=True)
    return [tuple(field(value) for value in row.split('\t')) for row in output.splitlines()]


def rows(vesta, card, view, *, active=False):
    return run(vesta, card, 'read', view, *(['--active'] if active else []))
