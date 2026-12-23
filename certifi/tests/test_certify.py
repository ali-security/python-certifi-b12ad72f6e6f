import hashlib
import os
import ssl
import unittest

import certifi

# Roots removed from the bundle: the e-Tugra roots, distrusted after e-Tugra's
# security incident (CVE-2023-37920), the expired Hongkong Post Root CA 1,
# GLOBALTRUST 2020, distrusted after its compliance incidents (CVE-2024-39689),
# and emSign ECC Root CA - G3 (CVE-2026-144304).
# Maps each label to its SHA-256 fingerprint as listed in cacert.pem.
REMOVED_ROOTS = {
    "Hongkong Post Root CA 1": "f9:e6:7d:33:6c:51:00:2a:c0:54:c6:32:02:2d:66:dd:a2:e7:e3:ff:f1:0a:d0:61:ed:31:d8:bb:b4:10:cf:b2",
    "E-Tugra Certification Authority": "b0:bf:d5:2b:b0:d7:d9:bd:92:bf:5d:4d:c1:3d:a2:55:c0:2c:54:2f:37:83:65:ea:89:39:11:f5:5e:55:f2:3c",
    "E-Tugra Global Root CA RSA v3": "ef:66:b0:b1:0a:3c:db:9f:2e:36:48:c7:6b:d2:af:18:ea:d2:bf:e6:f1:17:65:5e:28:c4:06:0d:a1:a3:f4:c2",
    "E-Tugra Global Root CA ECC v3": "87:3f:46:85:fa:7f:56:36:25:25:2e:6d:36:bc:d7:f1:6f:c2:49:51:f2:64:e4:7e:1b:95:4f:49:08:cd:ca:13",
    "GLOBALTRUST 2020": "9a:29:6a:51:82:d1:d4:51:a2:e3:7f:43:9b:74:da:af:a2:67:52:33:29:f9:0f:9a:0d:20:07:c3:34:e2:3c:9a",
    "emSign ECC Root CA - G3": "86:a1:ec:ba:08:9c:4a:8d:3b:be:27:34:c6:12:ba:34:1d:81:3e:04:3c:f9:e8:a8:62:cd:5c:57:a3:6b:be:6b",
}

# A root that stays trusted, so the fingerprint check cannot pass vacuously.
ISRG_ROOT_X1 = "96:bc:ec:06:26:49:76:f3:74:60:77:9a:cf:28:c5:a7:cf:e8:a3:c0:aa:e1:1a:8f:fc:ee:05:c0:bd:df:08:c6"

# The other emSign roots stay trusted: only the ECC G3 root is removed.
RETAINED_EMSIGN_ROOTS = {
    "emSign Root CA - G1": "40:f6:af:03:46:a9:9a:a1:cd:1d:55:5a:4e:9c:ce:62:c7:f9:63:46:03:ee:40:66:15:83:3d:c8:c8:d0:03:67",
    "emSign Root CA - C1": "12:56:09:aa:30:1d:a0:a2:49:b9:7a:82:39:cb:6a:34:21:6f:44:dc:ac:9f:39:54:b1:42:92:f2:e8:c8:60:8f",
    "emSign ECC Root CA - C3": "bc:4d:80:9b:15:18:9d:78:db:3e:1d:8c:f4:f9:72:6a:79:5d:a1:64:3c:a5:f1:35:8e:1d:db:0e:dc:0d:7e:b3",
}


def _trusted_fingerprints() -> set:
    # Load the bundle the way a TLS client does and fingerprint every root
    # the resulting context trusts.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=certifi.where())
    return {
        hashlib.sha256(der).hexdigest()
        for der in context.get_ca_certs(binary_form=True)
    }


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_removed_roots_are_not_trusted(self) -> None:
        trusted = _trusted_fingerprints()
        assert ISRG_ROOT_X1.replace(":", "") in trusted
        still_trusted = [
            label
            for label, fingerprint in REMOVED_ROOTS.items()
            if fingerprint.replace(":", "") in trusted
        ]
        assert still_trusted == []

    def test_removed_roots_are_not_listed(self) -> None:
        content = certifi.contents()
        still_listed = [
            label
            for label in REMOVED_ROOTS
            if f'# Label: "{label}"' in content
        ]
        assert still_listed == []

    def test_retained_emsign_roots_are_trusted(self) -> None:
        trusted = _trusted_fingerprints()
        missing = [
            label
            for label, fingerprint in RETAINED_EMSIGN_ROOTS.items()
            if fingerprint.replace(":", "") not in trusted
        ]
        assert missing == []
