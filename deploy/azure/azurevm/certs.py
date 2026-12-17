"""Issue Tenon certificates using a dedicated versioned Azure Key Vault RSA key per domain."""

import datetime as dt
import ipaddress
import re

from asn1crypto import keys, pem, x509
from cryptography import x509 as certs
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding


CA_NAMES = {'server': 'Tenon API serving CA', 'peer': 'Tenon peer CA', 'client': 'Tenon API client CA',
            'edge': 'Tenon extension CA', 'worker': 'Blip worker CA'}
API_DNS = 'tenon-api.tenon.svc'
# The three seeds have coordinator IDs 1..3. Node identities follow stable ordinals.
PEER_CN = r'tenon:(?:coordinator:[1-3]|node:@(?:0|[1-9][0-9]{0,2}))'
ENTRA_CN = r'entra:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
MORTISE_CN = r'mortise:mortise-(?:0|[1-9][0-9]{0,2}|100[0-2])'
BLIP_CN = r'blip:blip-(?:0|[1-9][0-9]{0,2})'


def spki(key):
    return keys.PublicKeyInfo.load(key.public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo))


def client(signer, root, cn, domain='client', previous=None):
    key = (serialization.load_pem_private_key(previous['key'].encode(), None) if previous
           else ec.generate_private_key(ec.SECP256R1()))
    csr = certs.CertificateSigningRequestBuilder().subject_name(certs.Name([])).sign(key, hashes.SHA256())
    return {
        'crt': issue(signer, root, domain, csr, [cn]).decode(),
        'key': key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode(),
    }


def clients(signer, root, ordinal, controller_id, previous=None):
    """Provision only the two service identities for this replica, never a CA key."""
    previous = previous or {}
    return {'azurevm': client(signer, root, 'entra:' + controller_id, previous=previous.get('azurevm')),
            'mortise': client(signer, root, f'mortise:mortise-{ordinal}', previous=previous.get('mortise'))}


def leaf_profile(domain, args):
    if domain == 'server' and len(args) == 2:
        names = [x509.GeneralName('dns_name', API_DNS), x509.GeneralName('dns_name', API_DNS + '.cluster.local')]
        names += [x509.GeneralName('ip_address', str(ipaddress.ip_address(ip))) for ip in args]
        return API_DNS, ['server_auth'], names
    if domain in ('edge', 'worker') and len(args) == 2:
        names = [x509.GeneralName('ip_address', str(ipaddress.ip_address(ip))) for ip in args]
        return f'mortise-{domain}', ['server_auth'], names
    if len(args) == 1:
        cn = args[0]
        if domain == 'peer' and re.fullmatch(PEER_CN, cn):
            return cn, ['server_auth', 'client_auth'], [x509.GeneralName('dns_name', 'tenon')]
        if domain == 'client' and any(re.fullmatch(p, cn) for p in (MORTISE_CN, ENTRA_CN, BLIP_CN)):
            return cn, ['client_auth'], []
        if (domain == 'edge' and cn == 'tenon') or (domain == 'worker' and re.fullmatch(BLIP_CN, cn)):
            return cn, ['client_auth'], []
    raise ValueError(f'invalid {domain} certificate arguments')


def issue(vault, root, domain, csr=None, args=(), *, admin=False):
    # Only take the proven public key from the guest. The deployer owns subject, SANs and usage.
    ca = csr is None
    public = root if ca else csr.public_key()
    if not ca and (not isinstance(public, ec.EllipticCurvePublicKey)
                   or not isinstance(public.curve, ec.SECP256R1) or not csr.is_signature_valid):
        raise ValueError('expected a signed P-256 CSR')
    issuer = subject = x509.Name.build({'common_name': CA_NAMES[domain]})
    extensions = [
        ('basic_constraints', True, {'ca': True, 'path_len_constraint': 0} if ca else {'ca': False}),
        ('key_usage', True, {'key_cert_sign', 'crl_sign'} if ca else {'digital_signature'}),
        ('key_identifier', False, spki(public).sha1),
        ('authority_key_identifier', False, {'key_identifier': spki(root).sha1}),
    ]
    if not ca:
        cn, usage, names = leaf_profile(domain, args)
        attrs = {'common_name': cn}
        if domain == 'client' and re.fullmatch(MORTISE_CN, cn):
            # The base role and the installed Controllers bind the same group.
            attrs['organization_name'] = 'mortise'
        subject = x509.Name.build(attrs)
        extensions.append(('extended_key_usage', False, usage))
        if names:
            extensions.append(('subject_alt_name', False, names))
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if admin:
        if ca or domain != 'client' or not re.fullmatch(ENTRA_CN, cn):
            raise ValueError('expected an Entra admin client')
        start, end = now, now + dt.timedelta(hours=1)
    else:
        start = now - dt.timedelta(minutes=5)
        # Mortise pins the exact DER of each worker identity in its static
        # listener configuration. This is a fabric trust anchor, not an API
        # credential. Renewing the latter must not silently change the pin.
        pin = domain == 'worker' and len(args) == 1
        end = now + dt.timedelta(days=3650 if ca or pin else 90)
    alg = {'algorithm': 'sha256_rsa'}
    tbs = x509.TbsCertificate({
        'version': 'v3', 'serial_number': certs.random_serial_number(), 'signature': alg,
        'issuer': issuer, 'subject': subject,
        'validity': {'not_before': x509.Time('utc_time', start), 'not_after': x509.Time('utc_time', end)},
        'subject_public_key_info': spki(public),
        'extensions': [{'extn_id': key, 'critical': critical, 'extn_value': value}
                       for key, critical, value in extensions],
    })
    signature = vault.sign(tbs.dump())
    root.verify(signature, tbs.dump(), padding.PKCS1v15(), hashes.SHA256())
    cert = x509.Certificate({'tbs_certificate': tbs, 'signature_algorithm': alg, 'signature_value': signature})
    return pem.armor('CERTIFICATE', cert.dump())


def verify_ca(root, domain, data):
    cert = certs.load_pem_x509_certificate(data)
    name = certs.Name([certs.NameAttribute(certs.NameOID.COMMON_NAME, CA_NAMES[domain])])
    if (cert.subject != name or cert.issuer != name or spki(cert.public_key()).dump() != spki(root).dump()
            or not cert.extensions.get_extension_for_class(certs.BasicConstraints).value.ca
            or not cert.extensions.get_extension_for_class(certs.KeyUsage).value.key_cert_sign):
        raise ValueError(f'key or domain does not match the deployed {domain} CA')
    root.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
