import json
import unittest
from src.investigator import investigate


class InvestigatorTests(unittest.TestCase):
    def test_redaction_and_dns_formats(self):
        base = dict(event_type="alert", alert={"signature_id": 2027757},
                    src_ip="192.0.2.1", dest_ip="192.0.2.2", proto="UDP", dest_port=53)
        rows = [json.dumps(dict(base, dns=d)) for d in [
            {"rrname": "Example.to."}, {"queries": [{"rrname": "example.to"}]}, {}]]
        result = investigate(rows, 2027757)
        self.assertEqual(result["top_dns_names"], [("domain-1", 2)])
        self.assertEqual(result["alerts_without_dns_name"], 1)
        self.assertEqual(result["top_routes"][0]["matches"], 3)
        self.assertNotIn("192.0.2.", str(result))
        self.assertNotIn("example.to", str(result).lower())

    def test_missing_fields(self):
        rows = ["bad", '{"event_type":"alert","alert":{"signature_id":2200000}}']
        result = investigate(rows, 2200000)
        self.assertEqual(result["skipped_input_rows"], 1)
        self.assertEqual(result["distinct_source_ips"], 0)
        self.assertEqual(result["missing_valid_time"], 1)
        self.assertEqual(investigate(rows, 2027757)["matches"], 0)
