import unittest
from review import review
def policy(action="s3:GetObject", resource="arn:aws:s3:::example/*", effect="Allow"):
    return {"Statement":{"Effect":effect,"Action":action,"Resource":resource}}
class ReviewTests(unittest.TestCase):
    def test_scoped(self): self.assertEqual(review(policy()), [])
    def test_wildcard(self): self.assertIn((0,"WILDCARD_ACTION"), review(policy("s3:*")))
    def test_resource(self): self.assertIn((0,"ALL_RESOURCES"), review(policy(resource="*")))
    def test_deny(self): self.assertEqual(review(policy("*","*","Deny")), [])
    def test_sensitive(self): self.assertIn((0,"SENSITIVE_ACTION"), review(policy("IAM:PassRole")))
    def test_negated(self): self.assertIn((0,"NEGATED_SCOPE"), review({"Statement":{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}}))
    def test_invalid(self):
        with self.assertRaises(ValueError): review({"Statement": []})
