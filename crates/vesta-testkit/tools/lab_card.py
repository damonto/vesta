"""Factory settings for the Vesta interoperability test cards."""

CERT_LABEL = '1.3.6.1.4.1.32473/Vesta field test'
CERT_REGISTRAR = 'https://dloa.example.test/discovery'


def init_command(binary, database, eid, *options):
    return [binary, 'init', database, eid, '--certification-data', CERT_LABEL, CERT_REGISTRAR, *options]
