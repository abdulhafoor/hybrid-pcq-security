import unittest

from ml_assurance_engine.assurance_engine import protocol_assurance


POLICY = {
    "required_protocol": "TLSv1.3",
    "required_key_exchange": "X25519MLKEM768",
    "required_certificate_validation": "PASS"
}


class Phase12Tests(unittest.TestCase):

    def test_normal_hybrid(self):
        evidence = {
            "configuration": {
                "requested_key_exchange": "X25519MLKEM768"
            },
            "tls": {
                "protocol": "TLSv1.3",
                "negotiated_group": "X25519MLKEM768",
                "handshake": "SUCCESS"
            },
            "validation": {
                "certificate_validation": "PASS"
            }
        }
        result = protocol_assurance(evidence, {}, POLICY)
        self.assertEqual(result["security_decision"], "ASSURANCE_PASS")

    def test_downgrade(self):
        evidence = {
            "policy_key_exchange": "X25519MLKEM768",
            "observed_key_exchange": "X25519",
            "policy_violation": True,
            "protocol": "TLSv1.3",
            "handshake": "SUCCESS",
            "certificate_validation": "PASS"
        }
        validation = {
            "validation": {
                "security_decision": "CONTROLLED_VIOLATION_CONFIRMED"
            }
        }
        result = protocol_assurance(evidence, validation, POLICY)
        self.assertEqual(
            result["security_decision"],
            "POLICY_VIOLATION_CONFIRMED"
        )

    def test_missing_key_exchange(self):
        evidence = {
            "tls": {
                "protocol": "TLSv1.3",
                "handshake": "SUCCESS"
            },
            "validation": {
                "certificate_validation": "PASS"
            }
        }
        result = protocol_assurance(evidence, {}, POLICY)
        self.assertEqual(result["security_decision"], "POLICY_UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
