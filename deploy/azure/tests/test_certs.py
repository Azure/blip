"""Exercise the deployment issuer with a local stand-in for the vault signing operation."""

import datetime as dt
from ipaddress import ip_address
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU

from azurevm.certs import issue, verify_ca


OID = '01234567-89ab-cdef-0123-456789abcdef'


class TestVault:
    def __init__(self):
        self.key = rsa.generate_private_key(65537, 2048)

    def public(self):
        return self.key.public_key()

    def sign(self, data):
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())


class IssuerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ca = Path(tmp.name) / 'ca.crt'
        self.vault = TestVault()
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.request = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
            x509.NameAttribute(x509.NameOID.COMMON_NAME, 'tenon:node:*'),
            x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, 'system:masters')]))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('guest')]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([EKU.ANY_EXTENDED_KEY_USAGE]), critical=False))
        self.csr = self.request.sign(self.key, hashes.SHA256())

    def invoke(self, domain, *args):
        if not args:
            self.ca.write_bytes(issue(self.vault, self.vault.public(), domain))
            return
        return issue(self.vault, self.vault.public(), domain, self.csr, args)

    def check_leaf(self, domain, args, cn, usages, names):
        data = self.invoke(domain, *args)
        cert = x509.load_pem_x509_certificate(data)
        self.assertEqual(cert.public_key().public_numbers(), self.key.public_key().public_numbers())
        self.assertEqual(cert.subject, x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)]))
        self.assertEqual(cert.not_valid_after - cert.not_valid_before, dt.timedelta(days=90, minutes=5))
        ext = cert.extensions.get_extension_for_class
        self.assertEqual(ext(x509.SubjectKeyIdentifier).value,
                         x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()))
        self.assertEqual(ext(x509.AuthorityKeyIdentifier).value,
                         x509.AuthorityKeyIdentifier.from_issuer_public_key(self.vault.public()))
        self.assertFalse(ext(x509.BasicConstraints).value.ca)
        self.assertTrue(ext(x509.KeyUsage).value.digital_signature)
        self.assertFalse(ext(x509.KeyUsage).value.key_cert_sign)
        self.assertEqual(set(ext(x509.ExtendedKeyUsage).value), usages)
        if names:
            self.assertEqual(list(ext(x509.SubjectAlternativeName).value), names)
        else:
            self.assertRaises(x509.ExtensionNotFound, ext, x509.SubjectAlternativeName)
        for purpose, usage in [('sslserver', EKU.SERVER_AUTH), ('sslclient', EKU.CLIENT_AUTH)]:
            result = subprocess.run(['openssl', 'verify', '-CAfile', self.ca, '-purpose', purpose],
                                    input=data, capture_output=True)
            self.assertEqual(result.returncode == 0, usage in usages, result.stderr)
        return data

    def test_server(self):
        self.invoke('server')
        dns = 'tenon-api.tenon.svc'
        for node in ('10.42.0.11', '10.42.0.12'):
            ips = ('192.0.2.42', node)
            names = [x509.DNSName(dns), x509.DNSName(dns + '.cluster.local')]
            names += [x509.IPAddress(ip_address(ip)) for ip in ips]
            data = self.check_leaf('server', ips, dns, {EKU.SERVER_AUTH}, names)
            for option, address in [('-verify_hostname', dns), ('-verify_ip', ips[0]), ('-verify_ip', node)]:
                subprocess.run(['openssl', 'verify', '-CAfile', self.ca, option, address], input=data,
                               check=True, capture_output=True)
        self.assertRaises(ValueError, self.invoke, 'server', '192.0.2.42')
        self.assertRaises(ValueError, self.invoke, 'server', '192.0.2.42', 'guest')

    def test_worker_uri_is_issued_for_the_allocation_not_the_requested_subject(self):
        self.invoke('worker')
        self.check_leaf('worker', ['blip:blip-42'], 'blip:blip-42', {EKU.CLIENT_AUTH},
                        [x509.UniformResourceIdentifier('urn:tenon:blip:blip-42')])
        for name in ('blip:blip-01', 'blip:blip-1000', 'blip:*', 'mortise:mortise-0'):
            self.assertRaises(ValueError, self.invoke, 'worker', name)

    def test_service_signer_cannot_issue_admin_or_peer_credentials(self):
        self.invoke('service')
        self.check_leaf('service', ['azurevm:executor'], 'azurevm:executor', {EKU.CLIENT_AUTH}, [])
        self.check_leaf('service', ['blip:blip-42'], 'blip:blip-42', {EKU.CLIENT_AUTH}, [])
        for cn in ('entra:' + OID, 'tenon:coordinator:2', 'tenon:node:@5', 'azurevm:other', 'mortise:mortise-1003'):
            self.assertRaises(ValueError, self.invoke, 'service', cn)

    def test_peer(self):
        self.invoke('peer')
        for cn in ('tenon:coordinator:1', 'tenon:coordinator:3', 'tenon:node:@0', 'tenon:node:@42', 'tenon:node:@999'):
            self.check_leaf('peer', [cn], cn, {EKU.SERVER_AUTH, EKU.CLIENT_AUTH}, [x509.DNSName('tenon')])
        for cn in ('tenon:coordinator:*', 'tenon:coordinator:01', 'tenon:node:*', 'tenon:node:1000',
                   'tenon:node:@00', 'tenon:node:@01', 'tenon:node:@1000', 'tenon:node:@-1', 'tenon:node:@1\n',
                   'tenon:node:@١', 'tenon-bootstrap', 'entra:' + OID):
            self.assertRaises(ValueError, self.invoke, 'peer', cn)
        self.assertRaises(ValueError, self.invoke, 'peer', 'tenon:node:@0', 'tenon:coordinator:1')

    def test_client(self):
        self.invoke('client')
        self.check_leaf('client', ['entra:' + OID], 'entra:' + OID, {EKU.CLIENT_AUTH}, [])
        for cn in ('tenon:node:@0', 'tenon:coordinator:1', 'tenon-bootstrap', 'entra:admin', 'entra:' + OID.upper(),
                   'entra:' + OID.replace('-', ''), 'tenon-admin:*', 'tenon-admin:' + OID + '/O=system:masters'):
            self.assertRaises(ValueError, self.invoke, 'client', cn)
        self.assertRaises(ValueError, self.invoke, 'client', 'tenon-bootstrap', 'entra:' + OID)

    def test_admin_requires_entra_client(self):
        for domain, cn in [('client', 'tenon-bootstrap'), ('client', 'tenon-admin:' + OID),
                           ('client', 'mortise:mortise-0'), ('peer', 'tenon:node:@0')]:
            self.assertRaises(ValueError, issue, self.vault, self.vault.public(), domain, self.csr, [cn], admin=True)
        self.assertRaises(ValueError, issue, self.vault, self.vault.public(), 'client', admin=True)

    def test_ca_binding(self):
        ca = issue(self.vault, self.vault.public(), 'client')
        verify_ca(self.vault.public(), 'client', ca)
        for domain in ('peer', 'server'):
            self.assertRaises(ValueError, verify_ca, self.vault.public(), domain, ca)
        self.assertRaises(ValueError, verify_ca, TestVault().public(), 'client', ca)

    def test_invalid_csr(self):
        self.invoke('client')
        for key in (ec.generate_private_key(ec.SECP384R1()), self.vault.key):
            self.csr = self.request.sign(key, hashes.SHA256())
            self.assertRaises(ValueError, self.invoke, 'client', 'entra:' + OID)
        der = self.request.sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        self.csr = x509.load_der_x509_csr(der[:-1] + bytes([der[-1] ^ 1]))
        self.assertRaises(ValueError, self.invoke, 'client', 'entra:' + OID)
